import sys
import json
import gzip
import shutil
import sqlite3
import logging
import requests
import datetime
from pathlib import Path
from base64 import b64decode
from contextlib import closing
from custom_exceptions import *
from interesting_table import InterestingTable
from Crypto.Protocol.KDF import HKDF
from Crypto.Hash import SHA256
from Crypto.Cipher import AES
from base64 import b64encode
import hmac

interesting_tables_msgstore = [
    InterestingTable("message", "_id", ["_id", "chat_row_id", "from_me", "status", "timestamp", "message_type", "text_data"]),
    InterestingTable("chat", "created_timestamp", ["created_timestamp", "subject"]), # the additional needed fields ("_id" and "jid_row_id") have been hardcoded in the appropriate function (create_sql_script) since they are used to join the tables
    InterestingTable("jid", "user", ["user", "server", "raw_string"]), # the additional needed field ("_id") has been hardcoded in the appropriate function (create_sql_script) since it is used to join the tables
]

extra_msgstore_tables = [
    InterestingTable("message_location", "latitude", ["latitude", "longitude"]), # again, we skipped message_row id, since it is hardcoded in the way the query is created
    InterestingTable("message_media", "media_job_uuid", ["media_job_uuid", "file_path", "media_key_timestamp", "media_key", "message_url", "mime_type", "media_name", "file_hash", "enc_file_hash"]),
]

interesting_tables_wa = [
    InterestingTable("wa_contacts", "_id", ["_id", "jid", "display_name", "wa_name", "nickname", "company", "status", "number", "raw_contact_id"]),
]

contact_types = {
    "s.whatsapp.net": "contact",
    "lid": "lid",
    "g.us": "group chat",
    "newsletter": "channel/newsletter",
    "broadcast": "broadcast"
}

message_types = {
    0: "text message",
    1: "image", # ref to "message_media" table
    2: "audio", # ref to "message_media" table
    3: "video", # ref to "message_media" table
    4: "contact card",
    5: "location (static)", # ref to "message_location" table
    7: "system info",
    9: "file/attachment",

    13: "gif", # ref to "message_media" table
    15: "deleted message",
    16: "location (live)",
    20: "sticker", # ref to "message_media" table
    66: "poll",
    92: "group(?) event", # ref to "message_event" table
}

useful_message_types = {
    0: "text message",
    1: "image",
    2: "audio",
    3: "video",
    # 4: "contact card",
    5: "location (static)",
    # 7: "system info",
    9: "file/attachment",

    # 13: "gif",
    # 15: "deleted message",
    # 16: "location (live)",
    # 20: "sticker",
}
message_types_with_media_to_decrypt = {1, 2, 3, 9, 13, 20} # We don't care about stickers. Alternatively, add all those that have keys in the "appinfo" dictionary

appinfo = {
    0: b"WhatsApp Link Thumbnail Keys", # ???
    1: b"WhatsApp Image Keys",
    2: b"WhatsApp Audio Keys",
    3: b"WhatsApp Video Keys",
    9: b"WhatsApp Document Keys",
    13: b"WhatsApp Video Keys",
    20: b"WhatsApp Image Keys",
    23: b"WhatsApp Image Keys",
    25: b"WhatsApp Image Keys",
    26: b"WhatsApp Document Keys",
    28: b"WhatsApp Video Keys",
    29: b"WhatsApp Video Keys",
    35: b"WhatsApp History Keys",
    37: b"WhatsApp Image Keys",
    42: b"WhatsApp Image Keys",
    43: b"WhatsApp Video Keys",
    44: b"WhatsApp Image Keys",
    57: b"WhatsApp Image Keys",
    65: b"WhatsApp Payment Background Keys",
    81: b"WhatsApp Video Keys",
    82: b"WhatsApp Audio Keys",
    105: b"WhatsApp Sticker Pack Keys",
    109: b"WhatsApp App State Keys",
}

def download_file(url, savepath):
    try:
        response = requests.get(url, stream=True)
        if response.status_code == 200:
            with open(savepath, 'wb') as f:
                for chunk in response.iter_content(chunk_size= 8192):
                    f.write(chunk)
            return True
        else:
            return False
    except requests.exceptions.RequestException as e:
        return False

def validate_media(iv, file_data, mac_key, mac):
    return hmac.new(mac_key, iv + file_data, SHA256).digest()[:10] == mac

def decrypt_media(media_key, media_type, file_data):
    enc_data, mac = file_data[:-10], file_data[-10:]
    try:
        assert len(enc_data) % 16 == 0
        key_expanded = HKDF(media_key, 80, salt= b"", hashmod= SHA256, context= appinfo[media_type])
        iv, cipherkey, mac_key = key_expanded[:16], key_expanded[16:48], key_expanded[48:80]
        assert validate_media(iv, enc_data, mac_key, mac)

        aes = AES.new(key= cipherkey, mode= AES.MODE_CBC, iv= iv)
        dec = aes.decrypt(enc_data)
    except Exception as ee:
        print("Error in decryption")
        print(ee)
    return dec

def download_and_decrypt(media_key, media_type, url, savepath, encfile_hash):
    ret = download_file(url, savepath)
    if not ret:
        return ret
    encdata = savepath.read_bytes()

    # file validation
    if SHA256.new(encdata).digest() != encfile_hash:
        return False
    
    data = decrypt_media(media_key, media_type, encdata)
    savepath.write_bytes(data)
    return True

def parse_phone_number_from_jid(jid):
    return jid.split("@")[0]

def xml_get(xml_data, key, default= "", value_type= "string"):
    start_string = f'''<{value_type} name="{key}">'''
    end_string = f'</{value_type}>'
    if start_string not in xml_data:
        return ""
    return xml_data.split(start_string)[1].split(end_string)[0]

def get_self_data(data_folder: Path, avatar_savepath):
    self_json = {}
    msgstore_db = data_folder / "db" / "msgstore.db"
    if not msgstore_db.exists():
        pass

    with closing(sqlite3.connect(msgstore_db)) as db:
        db.row_factory = sqlite3.Row
        with closing(db.cursor()) as cur:
            try:
                query = f'''select key, value from props where key = "user_push_name";''' # hardcoded query for name
                res = cur.execute(query)

                for row in res:
                    rowdict = {k: v for k, v in dict(row).items() if v}
                    name = rowdict["value"]
                    
            except sqlite3.OperationalError:
                logging.warning(f'''Table "props" not found in msgstore.db''')
                name = ""
    self_json["name"] = name

    sp_folder = data_folder / "sp"
    whatsapp_prefs = (sp_folder / "com.whatsapp_preferences_light.xml")
    if not whatsapp_prefs.exists():
        pass

    prefs_data = whatsapp_prefs.read_text(encoding= "utf-8")
    # ("ph", "number") # don't get the phone number from the xml, since jid is preferrable
    for xml_key, json_key in [("my_current_status", "status")]:
        self_json[json_key] = xml_get(prefs_data, xml_key)

    jid = xml_get(prefs_data, "registration_jid")
    self_json["number"] = jid
    avatars_folder = data_folder / "f" / "Avatars"
    path2avatar = rename_and_get_avatar_path(avatars_folder, "me", avatar_savepath) # self image is always named "me.j"
    self_json["avatar"] = path2avatar

    return self_json

def rename_and_get_avatar_path(avatars_folder: Path, jid, savepath: Path):
    whatsapp_folder = avatars_folder.parent.parent.parent.parent
    avatar_path = avatars_folder / (jid + ".j")
    if avatar_path.exists():
        new_name = avatar_path.with_suffix(".jpg")
        if not new_name.exists():
            avatar_path.rename(new_name)
        new_path = savepath / new_name.name
        if new_name.exists():
            try:
                shutil.copy(new_name, new_path)
            except Exception as e:
                pass

        return str(new_name.name)
    else:
        return ""

def format_contact(contact_data: dict, avatars: Path, savepath: Path):
    contact_json = {}
    is_group = False

    jid = contact_data["jid"]
    suffix = jid.split("@")[-1]
    contact_type = contact_types.get(suffix, "contact")

    if contact_type not in {"group chat", "contact"}: # we don't care about lid/newsletter broadcast
        return None
    
    if contact_type == "group chat":
        is_group = True
        group_name = contact_data.get("display_name", "unknown_group")
        return group_name, contact_json, is_group # contact_json is empty, is_group is True
    
    name_order = ["wa_name", "display_name", "nickname"] # types of names, by (arbitrary?) order of significance
    name = None
   
    for name_type in name_order:
        contact_name = contact_data.get(name_type, False)
        if contact_name:
            if name == None:
                name = contact_name
                break
            # else:
            #     contact_json[name_type] = contact_name
    
    phone_number = parse_phone_number_from_jid(contact_data["jid"])
    if name == None:
        name = jid
    contact_json["name"] = name

    for dataname in ["status", "company"]:
        contact_json[dataname] = contact_data.setdefault(dataname, "")

    avatar_path = rename_and_get_avatar_path(avatars, jid, savepath)
    contact_json["avatar"] = avatar_path

    return phone_number, contact_json, is_group

def get_contacts(wa_db, avatars, savepath):
    wa_contacts = {}
    groups = {}
    DMs = {}

    avatar_savepath = savepath / "Avatars"
    avatar_savepath.mkdir(parents=True, exist_ok=True)
    
    with closing(sqlite3.connect(wa_db)) as db:
        db.row_factory = sqlite3.Row
        with closing(db.cursor()) as cur:
            
            for table in interesting_tables_wa:
                try:
                    columns_string = ", ".join(table.interesting_columns)
                    query = f"select {columns_string} from {table.name};"
                    res = cur.execute(query)

                    for row in res:
                        rowdict = {k: v for k, v in dict(row).items() if v}
                        formatted_result = format_contact(rowdict, avatars, avatar_savepath)

                        if formatted_result == None:
                            continue

                        contact_name, formatted_contact_data, is_group = formatted_result
                        if is_group:
                            groups[contact_name] = [] # this will be populated with the message history of messages sent in that group
                        else:
                            wa_contacts[contact_name] = formatted_contact_data
                            DMs[formatted_contact_data["name"]] = [] # this will be populated with message history sent to/from that contact
                except sqlite3.OperationalError:
                    logging.warning(f'''Table {table.name} not found in DB''')
                    continue
    return wa_contacts, groups, DMs

def create_sql_script(message_cols, chat_cols, jid_cols, extra_tables):
    tables_list = [("MESSAGE_TABLE", message_cols), ("CHAT_TABLE", chat_cols), ("JID_TABLE", jid_cols), ("JID_TABLE2", ["user as sender_user"])]
    for extra_table in extra_tables:
        tables_list.append((extra_table.name.upper(), extra_table.interesting_columns))
    sep1 = ",\n    "
    chosen_cols = sep1.join([
        sep1.join([
            f"{cols[0]}.{col}" for col in cols[1]
        ]) for cols in tables_list
    ])

    sep2 = "\n"
    extra_joins = sep2.join([
        f"LEFT JOIN {extra_table.name} {extra_table.name.upper()} ON MESSAGE_TABLE._id = {extra_table.name.upper()}.message_row_id" for extra_table in extra_tables
    ])

    query_str = f'''SELECT 
    {chosen_cols}
-- the 4 lines below are hardcoded due to the way these 3 tables connect to each other
FROM message MESSAGE_TABLE
LEFT JOIN chat CHAT_TABLE ON MESSAGE_TABLE.chat_row_id = CHAT_TABLE._id
LEFT JOIN jid JID_TABLE ON CHAT_TABLE.jid_row_id = JID_TABLE._id
LEFT JOIN jid JID_TABLE2 ON MESSAGE_TABLE.sender_jid_row_id = JID_TABLE2._id
{extra_joins};
'''
    return query_str

def format_message(rowdict, savepath, number):
    '''
    given the "rowdict" returned by the sql query, transform the message into the desirable format, decrypt and download the file/attachment when needed (and not expired)
    '''
    msg_type = rowdict.get("message_type", 0)
    if msg_type not in useful_message_types.keys():
        return {}
    
    path2attachment = ""
    if msg_type in message_types_with_media_to_decrypt:
        timestamp = rowdict["timestamp"]
        if timestamp > datetime.datetime.timestamp(datetime.datetime.now()-datetime.timedelta(days= 30))*1000:
            original_file = Path(rowdict.get("media_name", rowdict.get("file_path", "")))
            original_file_name = original_file.stem
            file_ext = original_file.suffix
            uuid = rowdict.get("media_job_uuid", "")
            new_name = "_".join([uuid, original_file_name]) + file_ext
            download_url = rowdict.get("message_url", "")

            media_key = rowdict.get("media_key", "")
            # file_hash = b64decode(rowdict.get("file_hash", ""))
            enc_file_hash = b64decode(rowdict.get("enc_file_hash", ""))


            try:
                download_and_decrypt(media_key, media_type= msg_type, url= download_url, savepath= savepath / new_name, encfile_hash= enc_file_hash)
                path2attachment = f"{str(new_name)}"
            except Exception as eee:
                print(eee)
                #path2attachment = "(Failed to download attachment)"
                path2attachment = ""

        else:
            # expired
            # path2attachment = "(media link expired - can't download attachment)"
            path2attachment = ""

    if "message_url" in rowdict.keys() and msg_type not in message_types_with_media_to_decrypt:
        path2attachment = "(unknown attachment type)"

    msg_dict = {}
    
    msg_dict["number"] = number
    
    if msg_type == 5:
        msg_dict["content"] = f'''{rowdict.get("latitude", "")},{rowdict.get("longitude", "")}'''
    else:
        msg_dict["content"] = rowdict.get("text_data", "")
    msg_dict["filepath"] = path2attachment


    other_keys = [("timestamp", 0)]
    for k, default in other_keys:
        msg_dict[k] = rowdict.get(k, default)
    


    msg_dict["type"] = msg_type # type_name # using the numerical identifier "msg_type" instead of the explicit "type_name" to save space
    return msg_dict



def parse_whatsapp_dbs(data_folder, savepath):
    whatsApp_data = {}

    avatar_savepath = savepath / "Avatars"
    whatsApp_data["self"] = get_self_data(data_folder, avatar_savepath)
    self_number = whatsApp_data["self"]["number"]
    
    db_folder = data_folder / "db"
    wa = db_folder / "wa.db"
    msgstore = db_folder / "msgstore.db"

    avatars = data_folder / "f" / "Avatars"

    if not wa.exists():
        raise DatabaseError(f"Path: {wa} does not exist")
    if not msgstore.exists():
        raise DatabaseError(f"Path: {msgstore} does not exist")
    
    wa_contacts, wa_groups, DMs = get_contacts(wa, avatars, savepath)
    whatsApp_data["contacts"] = wa_contacts
    
    with closing(sqlite3.connect(msgstore)) as db:
        db.row_factory = sqlite3.Row
        with closing(db.cursor()) as cur:
            query = create_sql_script(*[table.interesting_columns for table in interesting_tables_msgstore], extra_msgstore_tables)
            try:
                res = cur.execute(query)
                for row in res:
                    rowdict = {k: v for k, v in dict(row).items() if v}

                    if "subject" in rowdict.keys(): # group message
                        group_name = rowdict["subject"]
                        sender_number = rowdict.get("sender_user", self_number)

                        wa_groups.setdefault(group_name, []) # if group not in wa_groups for some reason, add it
                        formatted_msg = format_message(rowdict, savepath, sender_number)
                        if formatted_msg:
                            wa_groups[group_name].append(formatted_msg)
                    elif "user" not in rowdict.keys(): # I think this case is true only for the very first entry of the db, which is "special"
                        continue
                    else:
                        contact = rowdict["user"]
                        if rowdict.get("from_me", 0) == 1:
                            sender_number = self_number
                        else:
                            sender_number = contact
                        
                        if contact not in wa_contacts:
                            # these are weird cases, types 6/7, they don't have actual message content
                            continue
                        contact_name = wa_contacts.get(contact, {"name": contact})["name"]
                        formatted_msg = format_message(rowdict, savepath, sender_number)
                        if formatted_msg:
                            DMs[contact_name].append(formatted_msg)

            except sqlite3.OperationalError:
                logging.warning(f'''Failed to query WhatsApp database''')

    cleaned_DMs = {k: v for k, v in DMs.items() if v != [] and not all(entry["type"] == 7 for entry in v)} # 1st condition is if empty chat and not connected, 2nd is if only "message" is simply connecting/adding contact, but without actual messages exchanged
    whatsApp_data["DMs"] = cleaned_DMs
    whatsApp_data["Groups"] = wa_groups
    return whatsApp_data


