import re
import sys
import json
import zlib
import shutil
import hashlib
import logging
import zipfile
import tarfile
from pathlib import Path
from base64 import b64decode
from functools import partial
from custom_exceptions import *
from Crypto.Hash import SHA1
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import unpad

HASH_ALGO = SHA1

def validate_path(path):
    if not path.exists():
        raise FileNotFoundError


def AESECB(dummy):
    # hardcoded key
    cipher = AES.new(b'0b1e96db05d64ea4', AES.MODE_ECB)
    return cipher.decrypt(dummy).strip(b"\x00")

def AESCBC(dummy):
    # hardcoded key
    cipher = AES.new(b'0b1e96db05d64ea4', AES.MODE_CBC, IV=b"\x00"*16)
    try:
        decdummy = unpad(cipher.decrypt(dummy), 16)
    except ValueError:
        raise PaddingError
    return decdummy

def get_SSM_DummyValue(path2backupHistoryInfo):
    backupHistoryinfo = path2backupHistoryInfo.read_text(encoding= "utf-8")
    regex = r"<Dummy>([0-9A-F]{96})</Dummy>"
    try:
        Dummy = bytes.fromhex(re.findall(regex, backupHistoryinfo)[0])
    except IndexError:
        logging.error('SSM_DummyValue not found at expected location in backup("backupHistoryInfo.xml"), something is wrong with the backup, create a new one')
        sys.exit(1)
    try:
        SSM_DummyValue = AESCBC(Dummy)
    except ValueError:
        SSM_DummyValue = AESECB(Dummy)
    return SSM_DummyValue

def get_SecurityLevel(path2SmartSwitchBackupjson):
    SmartSwitchBackupjson = json.loads(path2SmartSwitchBackupjson.read_text(encoding= "utf-8"))
    try:
        SecurityLevel = SmartSwitchBackupjson["SecurityLevel"]
    except KeyError:
        logging.error('"SecurityLevel" not found at the expected location in backup("SmartSwitchBackup.json"), something is wrong with backup, create a new one')
        sys.exit(1)
    return SecurityLevel

def get_EncodedCode(path2SmartSwitchBackupjson):
    SmartSwitchBackupjson = json.loads(path2SmartSwitchBackupjson.read_text(encoding= "utf-8"))
    EncodedCode = SmartSwitchBackupjson["EncodedCode"]
    return EncodedCode

def PIN_verification_process(PIN_guess, SSM_DummyValue, EncodedCode):
    KEY = PBKDF2(PIN_guess, SSM_DummyValue, dkLen= 32, count= 1000, hmac_hash_module= HASH_ALGO)
    V = b64decode(EncodedCode)
    IV, C = V[:16], V[16:]
    cipher = AES.new(KEY, AES.MODE_CBC, IV=IV)
    P = cipher.decrypt(C)
    if P.startswith(b'SmartSwitchMobileTestText0192837465)(*&^%$#@!'):
        return True
    return False

def PIN_bruteforce_ndigits(SSM_DummyValue, EncodedCode, ndigits= 4):
    for pin_num in range(10**ndigits):
        pin = f"{pin_num:>0{ndigits}}".encode()
        check = PIN_verification_process(pin, SSM_DummyValue, EncodedCode)
        if check:
            print(f"\nFound {ndigits}-digit PIN: {pin.decode()}")
            return pin
    else:
        print(f" --- Failed to find {ndigits}-digit PIN")
        return None

def PIN_bruteforce(SSM_DummyValue, EncodedCode):
    for ndigits in range(8):
        print(f"Trying all combination of PINs with {ndigits} digits", end= "")
        pin = PIN_bruteforce_ndigits(SSM_DummyValue, EncodedCode, ndigits)
        if pin != None:
            return pin
    else:
        print("Failed to find PIN(tried up to 8 digits)")
        sys.exit()

def type2_decryption(filedata):
    '''
    For AppList.bk, the decryption process is the same for basic and PIN-based backups
    '''
    V = b"SmartSwitchMobile"
    DK = hashlib.sha256(V).digest()
    KEY = DK[:16]
    IV, C = filedata[:16], filedata[16:]
    cipher = AES.new(KEY, AES.MODE_CBC, IV=IV)
    data = cipher.decrypt(C)
    
    try:
        data = unpad(data, 16)
    except ValueError:
        raise PaddingError
    return data

def convert(input_bytes):
    output = []
    for byte in input_bytes:
        if byte < 0x80:
            output.append(byte)
        else:
            output.append(0xef)
            output.append(0xbc | ((byte >> 6)))
            output.append(0x80 | (byte & 0x3f))
    return bytes(output)

def AndroidBackupRestore(data, key= None):
    # header format:
    # 4 lines containing:
    # 1) Magic string "ANDROID BACKUP"
    # 2) file format version
    # 3) compression version
    # 4) Encryption used("AES-256" or "none")
    # if encryption is not "none" then additionally 5 more lines are included
    # 5) user_salt
    # 6) checksum_salt
    # 7) number of pbkdf2 rounds
    # 8) user_iv
    # 9) master_key_blob
    
    data = data.split(b"\n")
    header = data[:4]
    assert header[0] == b"ANDROID BACKUP"
    file_version = int(header[1].decode())
    assert file_version < 6, f"Unsupported format version {file_version}"
    compression_version = int(header[2].decode())
    assert compression_version in [0, 1]
    encryption = header[3].decode()
    assert encryption in ["AES-256" or "none"], f'Unknown encryption method: "{encryption}"'
    if encryption == "none":
        main_body = b"\n".join(data[4:])
        return main_body
    
    assert key != None, "Key value not provided for decryption"
    rest_of_header = data[4:9]
    main_body = b"\n".join(data[9:])

    user_salt = bytes.fromhex(rest_of_header[0].decode())
    checksum_salt = bytes.fromhex(rest_of_header[1].decode())
    numrounds = int(rest_of_header[2].decode())
    user_iv = bytes.fromhex(rest_of_header[3].decode())
    encrypted_master_key_blob = bytes.fromhex(rest_of_header[4].decode())

    KEY = PBKDF2(key, user_salt, dkLen= 32, count= numrounds, hmac_hash_module= SHA1)
    cipher = AES.new(KEY, AES.MODE_CBC, IV=user_iv)
    
    try:
        decrypted_master_key_blob = unpad(cipher.decrypt(encrypted_master_key_blob), 16)
    except ValueError:
        raise PaddingError

    # decrypted blob format:
    # iv_length (1 byte) || iv (iv_length bytes) || key_length (1 byte) || key (key_length bytes) || key_checksum_length (1 byte) || key_checksum ( key_checksum_length bytes)
    ivlen = decrypted_master_key_blob[0]
    iv, decrypted_master_key_blob = decrypted_master_key_blob[1:ivlen+1], decrypted_master_key_blob[ivlen+1:]
    keylen = decrypted_master_key_blob[0]
    master_key, decrypted_master_key_blob = decrypted_master_key_blob[1:keylen+1], decrypted_master_key_blob[keylen+1:]
    checksumlen = decrypted_master_key_blob[0]
    checksum, decrypted_master_key_blob = decrypted_master_key_blob[1:checksumlen+1], decrypted_master_key_blob[checksumlen+1:]
    assert decrypted_master_key_blob == b""
    
    if file_version < 2:
        assert PBKDF2(master_key, checksum_salt, dkLen= 32, count= numrounds, hmac_hash_module= SHA1) == checksum, "Checksums don't match, invalid decryption key"
    assert PBKDF2(convert(master_key), checksum_salt, dkLen= 32, count= numrounds, hmac_hash_module= SHA1) == checksum, "Checksums don't match, invalid decryption key"

    cipher = AES.new(master_key, AES.MODE_CBC, IV=iv)
    
    try:
        decmain = unpad(cipher.decrypt(main_body), 16)
    except ValueError:
        raise PaddingError
    
    if compression_version == 0:
        return decmain
    return zlib.decompress(decmain)

def type3_decryption(filedata, SSM_DummyValue, PIN= None):
    '''
    Type3 files are data for application installed on the user smartphone
    They are stored in [app package name].data files
    Slight modification based on SecurityLevel(PIN or no PIN)'''
    if PIN == None: # basic backup
        KEY = SSM_DummyValue
    else: # PIN-based backup
        KEY = PBKDF2(PIN, SSM_DummyValue, dkLen= 32, count= 1000, hmac_hash_module= HASH_ALGO).hex().upper().encode()
    P = AndroidBackupRestore(filedata, KEY)
    return P

def type4_decryption(filedata, SSM_DummyValue):
    '''
    For files encrypted during a basic backup with the following file extensions:
    *.bk (except for AppList.bk which requires type2),
    *.br, *.conf, *.csv, *.db, *.edb, *.enc, *.exml, *.json, *.txtm *.xml, *.zip
    And for some files without file extensions(As seen in the SHEALTH2 case)
    '''
    KEY = hashlib.sha256(SSM_DummyValue).digest()[:16]
    IV, encdata = filedata[:16], filedata[16:]
    cipher = AES.new(KEY, AES.MODE_CBC, IV=IV)
    data = cipher.decrypt(encdata)
    try:
        data = unpad(data, 16)
    except ValueError:
        raise PaddingError
    return data

def type5_decryption(filedata, SSM_DummyValue, PIN):
    '''
    For files encrypted during a PIN-based backup with the following file extensions:
    *.bk (except for AppList.bk which requires type2),
    *.br, *.conf, *.csv, *.db, *.edb, *.enc, *.exml, *.json, *.txtm *.xml, *.zip, encrypt_*, *.ics, *.vcs
    And for some files without file extensions(As seen in the SHEALTH2 case)
    This is similar to type4 for the basic backups
    '''
    V2 = PBKDF2(PIN, SSM_DummyValue, dkLen= 32, count= 1000, hmac_hash_module= HASH_ALGO).hex().upper().encode()
    salt = filedata[0x10:0x20]
    KEY = PBKDF2(V2, salt, dkLen= 32, count= 1000, hmac_hash_module= HASH_ALGO)
    IV, encdata = filedata[:0x10], filedata[0x20:]
    cipher = AES.new(KEY, AES.MODE_CBC, IV=IV)
    data = cipher.decrypt(encdata)
    try:
        data = unpad(data, 16)
    except ValueError:
        raise PaddingError
    return data

def type6_decryption(filedata):
    '''
    For files encrypted during BOTH basic and PIN-based backups with the following file extensions:
    *.esmem, *.smem, *.ESSCM, *.ESPBM, *.ESMEM, *.ESNMM, *.SSCM, *.SPBM, *.SMEM *.SNMM
    As well as for the file SSMDummyValue.exml
    '''
    KEY = "epovviwlx,dirwq;sor0-fvksz,erwog"
    IV = "afie,crywlxoetka"
    file_blocks = [filedata[i*272:i*272 + 272] for i in range(len(filedata)//272)]
    P = b""
    
    print([len(fb) for fb in file_blocks])
    print(file_blocks[0])
    for i, block in enumerate(file_blocks):
        print(i)
        block = unpad(block, 16)
        cipher = AES.new(KEY, AES.MODE_CBC, IV=IV)
        P += cipher.decrypt(block)
    return P


def getMagic(android_id):
    Sbox = b"QT8yuhadpIn+Ut7KB0cJTBtj/EgNC2nkekJYnFPDtQEuJ5tH97St//00UrAE1rFfzh/LL90e+0xFeSuEov4cGzlbPlBEP/8H22RU17cCfyfjBlBZrwLmDLUec5OKIeD4CMKsKd34qAP615NCMtgJTSBUIT3VNTDJtPW6ZgU0aMj6zBKSSvXRtqj4DNlbj4Fambevhkp4tN18zixndgj2CE+DgE81X3CCD0AvzhNsAbMB4qVLmxyD3I4Bppj5U+nr45s8U4F*(xfn$1WzGUN@LyYMPwyN5Ok(V0bn"
    digest = hashlib.md5(android_id).digest()
    return bytes([Sbox[i] for i in digest])

def getDbKeyFromFile(android_id, encryptedKeystore, SHealthSalt):
    KEY = PBKDF2(getMagic(android_id), SHealthSalt, 32, 1000)
    cipher = AES.new(KEY, AES.MODE_ECB)
    Keystore = cipher.decrypt(encryptedKeystore)
    
    try:
        Keystore = unpad(Keystore, 16)
    except ValueError:
        raise PaddingError("Decryption of Keystore failed(incorrect padding)")
    return Keystore

def decrypt_SHEALTH_data(path2backup, algorithm, raw_output):
    SHEALTH_USEFUL_FILES = ["meta_data.json", "SHealthSalt", "encryptedKeystore", "SecureHealthData.db"]

    SHEALTH2 = "SHEALTH2"
    path2unzipped = path2backup / SHEALTH2 / SHEALTH2
    SHEALTH2zip = path2unzipped.with_suffix(".zip")
    try:
        validate_path(SHEALTH2zip)
    except FileNotFoundError:
        raise BackupFolderNotFoundError("SHEALTH2 not found in provided backup, make sure the app exists on the phone and you saved it during backup creation")
    
    with zipfile.ZipFile(SHEALTH2zip, 'r') as zip_ref:
        zip_ref.extractall(path2unzipped)

    # A backup without PIN encrypts the SamsungHealth data with type4 algorithm, and type5 if there's a PIN

    meta_data_file = path2unzipped / SHEALTH_USEFUL_FILES[0]
    SALT_file = path2unzipped / SHEALTH_USEFUL_FILES[1]
    encKeystore_file = path2unzipped / SHEALTH_USEFUL_FILES[2]
    encDB_file = path2unzipped / SHEALTH_USEFUL_FILES[3]

    try:
        validate_path(meta_data_file)
        validate_path(SALT_file)
        validate_path(encKeystore_file)
        validate_path(encDB_file)
    except FileNotFoundError:
        raise BackupFileNotFoundError("Files needed for DB decryption not found in decrypted SHEALTH2 folder of backup")
    
    meta_data = json.loads(algorithm(meta_data_file.read_bytes()))
    android_id = meta_data["android_id"].encode()
    SALT = algorithm(SALT_file.read_bytes())
    encKeystore = algorithm(encKeystore_file.read_bytes())
    encryptedDB = algorithm(encDB_file.read_bytes())
    
    Keystore = getDbKeyFromFile(android_id, encKeystore, SALT)

    # using the Keystore we can decrypt the encryptedDB
    # the process is detailed in the "decrypt_SHealthDB.py" script, briefly, from the Keystore a key is derived and then used to decrypt the database using standard SQLCipher(with some nonstandard arguments for the KDF)

    # create a directory if it does not already exist to store the encryptedDB and Keystore
    SHealth_files = raw_output / "SHealth_files"
    SHealth_files.mkdir(parents= True, exist_ok= True)

    # decrypt SHealth db
    import decrypt_SHealthDB
    try:
        decrypted_db = decrypt_SHealthDB.decrypt_db(SHealth_files, encryptedDB, Keystore)
    except Exception as e:
        logging.warning("Something went wrong with SHealth database decryption")
        raise e

    # extract data
    import parse_shealth_data
    try:
        return parse_shealth_data.parse_from_db(decrypted_db)
    except DatabaseError:
        logging.warning("SHealth database not found, something went wrong")

    

def decrypt_RUNESTONE_data(path2backup, algorithm, raw_output):
    RUNESTONE_INTERESTING_DB = "inferenceengine_logging.db"
    RUNESTONE_INTERESTING_TABLES = ["app_usage", "location_log", "motion_log", "wifi_connection_log"]

    RUNESTONE = "RUNESTONE"
    path2unzipped = path2backup / RUNESTONE / RUNESTONE
    RUNESTONEzip = path2unzipped.with_suffix(".zip")
    try:
        validate_path(RUNESTONEzip)
    except FileNotFoundError:
        raise BackupFolderNotFoundError("RUNESTONE not found in provided backup, make sure you saved the 'Settings' data when creating the backup, if it's still not found then potentially the phone version does not support Runestone")
    
    with zipfile.ZipFile(RUNESTONEzip, 'r') as zip_ref:
        zip_ref.extractall(path2unzipped)
        encfiles = [path2unzipped / file_in_zip.lstrip("/") for file_in_zip in zip_ref.namelist()]
    
    raw_decrypted = raw_output / "Runestone_files"
    raw_decrypted.mkdir(parents= True, exist_ok= True)

    # after decrypting, the files are jsons, every json has one table from one database corresponding to the Runestone 
    # the json has 3 fields of major importance, "db_name", "table_name" and "records", the last one containing the actual data for the table
    import parse_app_usage
    import parse_location_data

    for encfile in encfiles:
        try:
            decfile = algorithm(encfile.read_bytes())
        except PaddingError:
            logging.warning(f'''Failed to decrypt {decfile}(incorrect padding)''')
            continue
        
        # save all decrypted json for potential further analysis locally
        (raw_decrypted / encfile.name).with_suffix(".json").write_bytes(decfile)
        decfile = json.loads(decfile)
        
        if decfile["db_name"] == RUNESTONE_INTERESTING_DB and decfile["table_name"] in RUNESTONE_INTERESTING_TABLES:
            if decfile["table_name"] == 'app_usage':
                parsed_data = parse_app_usage.parse_from_backup(decfile)
            else:
                parsed_data = parse_location_data.parse_from_backup(decfile)
            yield parsed_data

def decrypt_SMS_data(path2backup, algorithm, raw_output):
    MESSAGE = "MESSAGE"
    path2unzipped = path2backup / MESSAGE / "Message"
    MESSAGEzip = path2unzipped.with_suffix(".smem")

    try:
        validate_path(MESSAGEzip)
    except FileNotFoundError:
        raise BackupFolderNotFoundError("MESSAGE not found in provided backup, make sure you saved the 'Messages' data when creating the backup, if it's still not found then potentially there are no SMS messages on the device")
    
    with zipfile.ZipFile(MESSAGEzip, 'r') as zip_ref:
        zip_ref.extractall(path2unzipped)
    
    raw_decrypted = raw_output / "Message_files"
    raw_decrypted.mkdir(parents= True, exist_ok= True)

    sms_db = path2unzipped / '!@ssm@!Message.edb'
    # these two databases seem to be containing the same information
    #rcs_db = path2unzipped / '!@ssm@!RCSMESSAGE!@ssm@!RcsMessage.edb'
    message_json_zip = path2unzipped /'!@ssm@!MESSAGE_JSON.zip'

    try:
        validate_path(sms_db)
        validate_path(message_json_zip)
    except FileNotFoundError:
        raise BackupFileNotFoundError("Files containing encrypted sms messages not found in backup")
    
    with zipfile.ZipFile(message_json_zip, 'r') as zip_ref:
        zip_ref.extractall(raw_decrypted)
        encfiles_nested = [raw_decrypted / file_in_zip.lstrip("/") for file_in_zip in zip_ref.namelist()]
        for en in encfiles_nested:
            (raw_decrypted / en.with_suffix("").name).with_suffix(".json").write_bytes(algorithm(en.read_bytes()))
            en.unlink(missing_ok= True)
            

    decrypted_sms_zip = (raw_decrypted / sms_db.name).with_suffix(".zip")
    decrypted_sms_zip.write_bytes(algorithm(sms_db.read_bytes()))

    decrypted_sms_db = None
    with zipfile.ZipFile(decrypted_sms_zip, 'r') as zip_ref:
        for member in zip_ref.namelist():
            data = zip_ref.open(member).read()
            decrypted_sms_file = raw_decrypted / Path(member).name
            (decrypted_sms_file).write_bytes(data)
            if decrypted_sms_file.name.endswith(".db"):
                decrypted_sms_db = decrypted_sms_file
    
    decrypted_sms_zip.unlink(missing_ok= True)


    if decrypted_sms_db != None:
        from parse_sms import parse_from_db
        extracted_sms = parse_from_db(decrypted_sms_db)
        return extracted_sms
    else:
        raise BackupFileNotFoundError("mmssms.db database missing from backup")



def decrypt_SBROWSER_data(path2backup, algorithm, raw_output):
    SBROWSER = "SBROWSER"

    path2unzipped = path2backup / SBROWSER / SBROWSER
    SBROWSERzip = path2unzipped.with_suffix(".zip")
    try:
        validate_path(SBROWSERzip)
    except FileNotFoundError:
        raise BackupFolderNotFoundError("SBROWSER not found in provided backup, make sure the app exists and you saved it during backup creation")
    
    with zipfile.ZipFile(SBROWSERzip, 'r') as zip_ref:
        zip_ref.extractall(path2unzipped)
    
    raw_decrypted = raw_output / "SBROWSER_files"
    raw_decrypted.mkdir(parents=True, exist_ok=True)

    backup_enc = path2unzipped / "backup.enc"

    try:
        validate_path(backup_enc)
    except FileNotFoundError:
        raise BackupFileNotFoundError("Encrypted SBROWSER backup file not found in SBROWSER folder of backup")

    decrypted_sbrowser_zip = (raw_decrypted / "backup").with_suffix(".zip")
    decrypted_sbrowser_zip.write_bytes(algorithm(backup_enc.read_bytes()))

    with zipfile.ZipFile(decrypted_sbrowser_zip, 'r') as zip_ref:
        for member in zip_ref.namelist():
            data = zip_ref.open(member).read()
            decrypted_file = raw_decrypted / Path(member).name
            
            try:
                (decrypted_file).write_bytes(data)
            except OSError as oserror:
                if decrypted_file.suffix in [".db-shm", ".db-wal"]:
                    pass
                else:
                    raise oserror
    decrypted_sbrowser_zip.unlink(missing_ok= True)

    import parse_chrome # named "parse_chrome" but it now includes Samsung Browser as well
    try:
        for extracted_data in parse_chrome.parse_sbrowser_data(raw_decrypted):
            yield extracted_data
    except DatabaseError:
        logging.warning("Could not find database, skipping chrome data")

def decrypt_WhatsApp_data(path2backup, algorithm, raw_output, aux_data_path):
    WhatsApp = "com.whatsapp.data"

    path2encdata = path2backup / "APKFILE" / WhatsApp
    decrypted_whatsapp_zip = path2encdata.with_suffix(".tar")
    
    try:
        validate_path(path2encdata)
    except FileNotFoundError:
        raise BackupFolderNotFoundError("WhatsApp not found in provided backup, make sure the app exists and you saved it during backup creation (the extra steps are required)")
    
    decrypted_whatsapp_zip.write_bytes(algorithm(path2encdata.read_bytes()))

    raw_decrypted = raw_output / "WhatsApp"
    raw_decrypted.mkdir(parents=True, exist_ok=True)
    with tarfile.open(decrypted_whatsapp_zip, 'r') as tar:
        for t in tar:
            if t.isdir():
                t.mode = 0o755
            else:
                t.mode = 0o644
        tar.extractall(raw_decrypted)

    whatsapp_data_folder = raw_decrypted / "apps" / "com.whatsapp"

    try:
        validate_path(whatsapp_data_folder / "db" / "msgstore.db")
    except FileNotFoundError:
        raise BackupFileNotFoundError("msgstore.db not found in provided backup, something went wrong with extraction")
    
    import parse_whatsapp
    downloaded_files_path = aux_data_path / "whatsapp"
    downloaded_files_path.mkdir(parents=True, exist_ok=True)
    try:
        extracted_data = parse_whatsapp.parse_whatsapp_dbs(whatsapp_data_folder, savepath= downloaded_files_path)
        return (raw_decrypted.name, extracted_data)
    except DatabaseError:
        logging.warning("Could not find database, skipping whatsapp data")
    

def analyze(path2backup, output, raw_output, PIN, extract_images= False):
    '''
    Given a Path() object with a path to an android backup, analyze it to decrypt the SHEALTH2 data and the RUNESTONE data
    '''

    try:
        validate_path(path2backup / "backupHistoryInfo.xml")
    except FileNotFoundError:
        logging.error('''Could not find "backupHistoryInfo.xml" file in backup, check the path is correct''')
        sys.exit(1)
    
    try:
        validate_path(path2backup / "SmartSwitchBackup.json")
    except FileNotFoundError:
        logging.error('''Could not find "SmartSwitchBackup.json" file in backup, check the path is correct''')
        sys.exit(1)

    
    SSM_Dummy = get_SSM_DummyValue(path2backup / "backupHistoryInfo.xml")
    SecLevel = get_SecurityLevel(path2backup / "SmartSwitchBackup.json")
    if SecLevel.upper() == "LEVEL_1":
        decryption_algo = partial(type4_decryption, SSM_DummyValue= SSM_Dummy)
        decryption_algo_2 = partial(type3_decryption, SSM_DummyValue= SSM_Dummy)
    elif SecLevel.upper() == "LEVEL_3":
        decryption_algo = partial(type5_decryption, SSM_DummyValue= SSM_Dummy, PIN= PIN)
        decryption_algo_2 = partial(type3_decryption, SSM_DummyValue= SSM_Dummy, PIN= PIN)
    else:
        logging.error("Unknown SecurityLevel")
        sys.exit(1)

    output_dir = Path(output)
    shutil.rmtree(output_dir, ignore_errors= True)
    output_dir.mkdir(parents= True, exist_ok= True)

    aux_data_dir = output_dir / "aux_data"
    shutil.rmtree(aux_data_dir, ignore_errors= True)
    aux_data_dir.mkdir(parents= True, exist_ok= True)


    # Runestone data extraction
    try:
        RUNESTONE_extracted_data = decrypt_RUNESTONE_data(path2backup, decryption_algo, raw_output)
        
        for data_tuple in RUNESTONE_extracted_data:
            (output_dir / (data_tuple[0] + ".json")).write_text(json.dumps(data_tuple[1]))
        logging.info("Successfully extracted Runestone data")

    except BackupFolderNotFoundError:
        logging.warning('Runestone data extraction failed because RUNESTONE folder is missing from backup')
    except Exception as e:
        logging.error("unknown error in decrypt_RUNESTONE_data function")
        logging.exception(e)


    # Samsung Health data extraction
    try:
        SHEALTH_extracted_data = decrypt_SHEALTH_data(path2backup, decryption_algo, raw_output)
        for data_tuple in SHEALTH_extracted_data:
            (output_dir / (data_tuple[0] + ".json")).write_text(json.dumps(data_tuple[1]))
        logging.info("Successfully extracted Samsung Health data")
    except BackupFolderNotFoundError: # replace with custom exception(as well as inside the decrypt_RUNESTONE_data function)
        logging.warning('Samsung Health data extraction failed because SHEALTH2 folder is missing from backup')
    except BackupFileNotFoundError:
        logging.warning('Samsung Health data extraction failed because necessary files for SHEALTH2 database decryption are missing from SHEALTH2 folder')
    except PaddingError:
        logging.warning('Samsung Health data extraction failed because decryption of some component failed(incorrect padding)')
    except Exception as e:
        logging.warning("unknown error in decrypt_SHEALTH_data function")
        logging.exception(e)

    # Samsung Internet browser data extraction
    try:
        SBROWSER_extracted_data = decrypt_SBROWSER_data(path2backup, decryption_algo, raw_output)
        for data_tuple in SBROWSER_extracted_data:
            (output_dir / (data_tuple[0] + ".json")).write_text(json.dumps(data_tuple[1]))
        logging.info("Successfully extracted Samsung Internet browser data")
    except BackupFolderNotFoundError:
        logging.warning('Samsung Internet data extraction failed because SBROWSER folder is missing from backup')
    except Exception as e:
        logging.warning("unknown error in decrypt_SBROWSER_data function")
        logging.exception(e)

    # (optional: image extraction)
    if extract_images:
        try:
            Photo = path2backup / "Photo"
            if not Photo.exists():
                raise BackupFolderNotFoundError
            from parse_photos import parse_images
            extracted_photos = parse_images(Photo)

            imagedir = aux_data_dir / "camera"
            shutil.rmtree(imagedir, ignore_errors= True)
            imagedir.mkdir(parents= True)
            # might take a while
            for extracted_photo in extracted_photos:
                (imagedir / extracted_photo[0]).write_bytes(extracted_photo[1])
            logging.debug("Successfully extracted images")
            
        except BackupFolderNotFoundError: #
            logging.warning('image data extraction failed because CAMERA folder is missing from backup')
        except BackupFileNotFoundError:
            logging.warning('image data extraction failed because PHOTO_INFO.json folder is missing from backup')
        except Exception as e:
            logging.warning("unknown error in parse_images function")
            logging.exception(e)
    
    # SMS decryption
    try:
        SMS_extracted_data = decrypt_SMS_data(path2backup, decryption_algo, raw_output)

        (output_dir / (SMS_extracted_data[0] + ".json")).write_text(json.dumps(SMS_extracted_data[1]))
        logging.info("Successfully extracted SMS data")

    except BackupFolderNotFoundError:
        logging.warning('SMS data extraction failed because MESSAGE folder is missing from backup')
    except BackupFileNotFoundError:
        logging.warning('SMS data extraction failed because SMS db is missing from backup')
    except Exception as e:
        logging.error("unknown error in decrypt_SMS_data function")
        logging.exception(e)
    
    try:
        whatsapp_extracted_data = decrypt_WhatsApp_data(path2backup, decryption_algo_2, raw_output, aux_data_dir)
        (output_dir / (whatsapp_extracted_data[0] + ".json")).write_text(json.dumps(whatsapp_extracted_data[1]))
        logging.info("Successfully extracted WhatsApp data")
    except BackupFolderNotFoundError:
        logging.warning('WhatsApp data extraction failed because WhatsApp files are missing from backup')
    except BackupFileNotFoundError:
        logging.warning('WhatsApp data extraction failed because WhatsApp files are missing from backup')
    except Exception as e:
        logging.error("unknown error in decrypt_WhatsApp_data function")
        logging.exception(e)

    
    logging.debug(f"Copied extracted data to {raw_output.resolve()}")
    logging.debug(f"Stored parsed data to {output_dir.resolve()}")
