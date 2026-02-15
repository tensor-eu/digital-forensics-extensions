import json
import sqlite3
import logging
from pathlib import Path
from contextlib import closing
from custom_exceptions import *
from base64 import b64decode, b64encode
from interesting_table import InterestingTable


# needed for encrypted cookie decryption
from Crypto.Cipher import AES
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Util.Padding import unpad

def toSigned32(n):
    n = int.from_bytes(n, 'big') & 0xffffffff
    return n | (-(n & 0x80000000))

def parse_tab_state(tab_state0):
    header, body = tab_state0[:20], tab_state0[20:]
    header = [toSigned32(header[4*i:4*i+4]) for i in range(len(header)//4)]
    tabs = {}
    while len(body) != 0:
        tabheader = body[:6]
        num, length = int.from_bytes(tabheader[:4], 'big'), int.from_bytes(tabheader[4:], 'big')
        tabbody = body[6:6+length]
        tabs[num] = tabbody.decode()
        body = body[6+length:]
        if len(body) == 0:
            break

    # format of header seems to be:
    # version(??? some number that's always 5) (4 bytes) || number of tabs(4 bytes) || number of incognito tabs(4 bytes) || number of incognito tabs - 1 (4 bytes) || number of tabs - 1 (4  bytes)
    return tabs

def jpg2json(path2textures):
    files = list(path2textures.glob('**/*.jpeg'))
    jpgjson = {}
    mediatype = 'image/jpeg'
    # Data URL format data:[<mediatype>][;base64],<data>
    for file in files:
        img = file.read_bytes()
        data = b64encode(img).decode()
        DataURL = f"data:{mediatype};base64,{data}"
        jpgjson[int(file.stem)] = DataURL
    return jpgjson

def parse_apps_and_textures(path2Chrome_data):
    tab_state0 = (path2Chrome_data / "app_tabs/0/tab_state0").read_bytes()
    all_tabs = parse_tab_state(tab_state0)

    path2textures = path2Chrome_data / "app_textures"
    jpg_json = jpg2json(path2textures)

    tab_json = []
    for tabnum, texture in jpg_json.items():
        try:
            tab_url = all_tabs[tabnum]
        except KeyError:
            continue
        tab_json.append({"url": tab_url, "texture": texture})
    return tab_json

def decrypt_cookie(encrypted_value):
    # hardcoded password, salt and IV values
    pwd = 'peanuts'
    salt = b'saltysalt'
    iv = b' ' * 16
    length = 16
    iterations = 1
    key = PBKDF2(pwd, salt, length, iterations)

    cipher = AES.new(key, AES.MODE_CBC, IV=iv)
    # Encrypted cookies should be prefixed with 'v10' according to the
    # Chromium code. Strip it off.
    encrypted_value = encrypted_value.lstrip(b"v10")
    
    try:
        decrypted_value = cipher.decrypt(encrypted_value)
        decrypted_value = unpad(decrypted_value, 16)
    except:
        # sometimes the length is not a multiple of 16
        # in tis case the first extra bytes left padded with null bytes are the new iv for decryption
        extra = len(encrypted_value) % 16
        new_iv = b"\x00"*(16 - extra) + encrypted_value[:extra]
        encrypted_value = encrypted_value[extra:]
        try:
            # in this case the iv is the first 16 bytes
            cipher = AES.new(key, AES.MODE_CBC, IV=new_iv)
            decrypted_value = cipher.decrypt(encrypted_value)
            decrypted_value = unpad(decrypted_value, 16)
            return decrypted_value
        except:
            return b'-'
    return decrypted_value

interesting_tables = {
    "Cookies": [
        InterestingTable("cookies", "creation_utc", ["creation_utc", "host_key", "top_frame_site_key", "name", "value", "encrypted_value", "path", "is_secure"]),
    ],
    "History": [
        InterestingTable("downloads", "start_time", ["start_time", "total_bytes", "tab_url"]),
        InterestingTable("keyword_search_terms", "term", ["term"]),
        InterestingTable("urls", "last_visit_time", ["last_visit_time", "url", "title"])
    ],
    "Web Data": [
        InterestingTable("autofill", 'date_created', ["date_created", "date_last_used", "name", "value", "count"])
    ]}

def parse_data_from_db(path2db, db_name):
    path2db = Path(path2db) / db_name
    if not path2db.exists():
        raise DatabaseError(f"Path: {path2db} does not exist")
    with closing(sqlite3.connect(path2db)) as my_db:
        my_db.row_factory = sqlite3.Row
        with closing(my_db.cursor()) as cur:
            
            # for every interesting table we care about, parse the data from the db and store the resulting json
            for table in interesting_tables[db_name]:
                try:
                    columns_string = ", ".join(table.interesting_columns)
                    query = f"select {columns_string} from {table.name};"
                    if db_name == "Cookies":
                        query = query.replace("encrypted_value", "hex(encrypted_value) AS encrypted_value")
                    res = cur.execute(query)
                    
                    data_json = []
                    for row in res:
                        row = dict(row)
                        enc_cookie = row.pop("encrypted_value", b"")
                        if enc_cookie != b"":
                            decrypted_cookie = decrypt_cookie(bytes.fromhex(enc_cookie))
                            try:
                                row["value"] = decrypted_cookie.decode()
                            except UnicodeDecodeError:
                                row["value"] = b64encode(decrypted_cookie).decode()
                        data_json.append(row)

                    yield (table.name, data_json)
                except sqlite3.OperationalError:
                    logging.warning(f'''Table {table.name} not found in DB {db_name}''')
                    continue

def parse_all_chrome_dbs(path2db):
    db_names = ["Cookies", "History", "Web Data"]
    extracted_data = []
    for db_name in db_names:
        for extracted_data in parse_data_from_db(path2db, db_name):
            yield extracted_data

def parse_all_chrome_data(path2chrome):
    yield ("tabs_and_textures", parse_apps_and_textures(path2chrome))
    for extracted_data in parse_all_chrome_dbs(path2chrome):
        yield extracted_data

def parse_all_sbrowser_dbs(path2db):
    db_names = ["History"]
    extracted_data = []
    for db_name in db_names:
        for extracted_data in parse_data_from_db(path2db, db_name):
            yield extracted_data

def parse_sbrowser_data(path2sbrowser):
    for extracted_data in parse_all_sbrowser_dbs(path2sbrowser):
        yield extracted_data






