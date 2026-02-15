import logging
from Crypto.Hash import SHA1
from Crypto.Protocol.KDF import PBKDF2

def decrypt_db(output_path_with_SHealth_files, encryptedDB, Keystore):
    '''
    Parameters
    ----------
    output_path_with_SHealth_files: pathlib.PosixPath 
        target output folder where the encrypted db, the Keystore and the decrypted db will be stored
    encryptedDB: bytes
        encrypted data of encryptedDB
    Keystore: bytes
        Keystore bytes
    
    Returns
    -------
    path_to_decrypted_db: Path() object with the location of the stored decrypted db
    '''
    
    path_to_enc_db = output_path_with_SHealth_files / "encrypted_db"
    path_to_Keystore = output_path_with_SHealth_files / "Keystore"


    path_to_decrypted_db = output_path_with_SHealth_files / 'decrypted_db.db'
    # remove file if it exists
    path_to_decrypted_db.unlink(missing_ok= True)

    
    salt = encryptedDB[:16]
    path_to_enc_db.write_bytes(encryptedDB)
    path_to_Keystore.write_bytes(Keystore)

    key1 = PBKDF2(Keystore, salt, dkLen= 32, count= 0xfa0, hmac_hash_module= SHA1)

    # this is done internally by SQLCipher
    # salt2 = bytes([i^0x3a for i in salt])
    # key2 = PBKDF2(key1, salt2, dkLen=32, count=2, hmac_hash_module= SHA1)
    sqlite_key = f"x'{key1.hex() + salt.hex()}'"
    logging.debug(f"{sqlite_key = }")

    cmds_to_exec = f'''
    PRAGMA cipher_migrate;
    PRAGMA key = "{sqlite_key}";
    PRAGMA kdf_iter = 256000;
    PRAGMA cipher_page_size = 4096;
    PRAGMA cipher_use_hmac = 1;
    PRAGMA cipher_plaintext_header_size = 0;
    PRAGMA cipher_hmac_algorithm = HMAC_SHA1;
    PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;
    -- Decrypt database and export it
    ATTACH DATABASE "{path_to_decrypted_db}" AS plaintext KEY ""; -- empty key to disable encryption
    SELECT sqlcipher_export('plaintext');
    DETACH DATABASE plaintext
    '''

    from sqlcipher3 import dbapi2 as sqlite
    conn = sqlite.connect(path_to_enc_db)
    with conn:
        c = conn.cursor()
        c.executescript(cmds_to_exec)
    
    return path_to_decrypted_db


