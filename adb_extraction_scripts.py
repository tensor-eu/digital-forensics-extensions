import sys
import json
import zlib
import time
import shutil
import logging
import subprocess
from pathlib import Path, PurePosixPath
from custom_exceptions import *
from base64 import b64decode, b64encode

def execute_command(cmd, exit_on_fail= True):
    try:
        res = subprocess.run(cmd, shell= True, check= True, stdout= subprocess.PIPE)
    except subprocess.CalledProcessError as e:
        if exit_on_fail:
            logging.error(f"Something went wrong when executing {cmd} command")
            logging.exception(e)
            sys.exit(1)


def decrypt_and_copy_Runestone(adb_path, raw_output):
    # send intent for db decryption
    cmd = f'''{adb_path} shell "su -c 'am broadcast -a com.samsung.android.rubin.debugmode.EXPORT_DATABASES --receiver-permission com.samsung.android.rubin.debugmode.ACCESS_DEBUG_MODE'"'''

    execute_command(cmd)
    time.sleep(1)
    # hardcoded path of Runestone Databases on the mobile phone
    path2runestone = '/storage/emulated/0/Android/data/com.samsung.android.rubin.app/files/Runestone_Databases'
    path2tmpfolder = '/data/local/tmp'
    savepath = path2tmpfolder + '/Runestone_Databases'

    # remove preexisting copy in tmp folder on the mobile device
    cmd = f'''{adb_path} shell "su -c 'cd {path2tmpfolder} && rm -r {savepath}'"'''
    execute_command(cmd, exit_on_fail= False) # in case it's a new db we don't want to exit

    # copy db files to tmp folder
    cmd = f'''{adb_path} shell "su -c 'cp -r {path2runestone} {savepath}'"'''
    execute_command(cmd)

    # change permissions to pull the files locally
    cmd = f'''{adb_path} shell "su -c 'chmod -R o+r {savepath}'"'''
    execute_command(cmd)

    Runestone_DBs_old = raw_output / "Runestone_Databases"
    Runestone_DBs_old.mkdir(parents=True, exist_ok=True)
    Runestone_DBs = raw_output / "Runestone_files"
    shutil.rmtree(Runestone_DBs, ignore_errors= True)

    # pull files locally
    cmd = f'''{adb_path} pull {savepath} {raw_output}/'''
    execute_command(cmd)
    logging.debug("Copied Runestone Databases locally")
    shutil.move(Runestone_DBs_old, Runestone_DBs)

    # extracting data from Runestone
    import parse_app_usage
    import parse_location_data
    
    try:
        parsed_app_usage = parse_app_usage.parse_from_db(Runestone_DBs)
        yield parsed_app_usage
    except DatabaseError:
        logging.warning("Could not find database, skipping app_usage")
    try:
        for location_json in parse_location_data.parse_from_db(Runestone_DBs):
            yield location_json
    except DatabaseError:
        logging.warning("Could not find database, skipping location data")



def copy_forest(adb_path, raw_output):

    # hardcoded path of forest databases on the mobile phone
    path2forest = "/data/data/com.samsung.android.forest/databases"
    path2tmpfolder = '/data/local/tmp'
    savepath = path2tmpfolder + '/forest_files'

    # remove preexisting copy in tmp folder on the mobile device
    cmd = f'''{adb_path} shell "su -c 'cd {path2tmpfolder} && rm -r {savepath}'"'''
    execute_command(cmd, exit_on_fail= False) # in case it's a new db we don't want to exit

    # copy db files to tmp folder
    cmd = f'''{adb_path} shell "su -c 'cp -r {path2forest} {savepath}'"'''
    execute_command(cmd)

    # change permissions to pull the files locally
    cmd = f'''{adb_path} shell "su -c 'chmod -R o+r {savepath}'"'''
    execute_command(cmd)

    forest_DBs = raw_output / "forest_files"
    shutil.rmtree(forest_DBs, ignore_errors= True)
    forest_DBs.mkdir(parents=True, exist_ok=True)

    # pull files locally
    cmd = f'''{adb_path} pull {savepath} {raw_output}/'''
    execute_command(cmd)
    logging.debug("Copied forest Databases locally")
    
    import parse_forest
    try:
        app_usage, grouped_app_usage = parse_forest.parse_forest(forest_DBs)
        return ("forest_app_usage", app_usage), ("forest_grouped_app_usage", grouped_app_usage)
    except DatabaseError:
        logging.warning("Could not find database for forest app usage data, skipping forest")
        
    return ()
    

def copy_chrome_data(adb_path, raw_output):
    # can't use "Path()" here because it breaks on windows(since this is the path in the android device, which uses Posixpath)
    path2Default = PurePosixPath("/data/data/com.android.chrome/app_chrome/Default")
    path2Cookies = path2Default / "Cookies"
    path2History = path2Default / "History"
    path2Web_Data = path2Default / "Web\ Data"
    #path2Login_Data = path2Default / "Login\ Data"
    path2textures = "/data/data/com.android.chrome/app_textures"
    path2tabs = "/data/data/com.android.chrome/app_tabs"

    path2tmpfolder = '/data/local/tmp'
    savepath = path2tmpfolder + '/Chrome_files'

    # remove preexisting copy in tmp folder on the mobile device
    cmd = f'''{adb_path} shell "su -c 'cd {path2tmpfolder} && rm -r {savepath}'"'''
    execute_command(cmd, exit_on_fail= False)
    
    # Create directory for files
    cmd = f'''{adb_path} shell "su -c 'cd {path2tmpfolder} && mkdir {savepath}'"'''
    execute_command(cmd, exit_on_fail= False)

    # copy files to tmp folder
    for ppath in [path2Cookies, path2History, path2Web_Data, path2textures, path2tabs]:
        try:
            cmd = f'''{adb_path} shell "su -c 'cp -r {ppath} {savepath}'"'''
            execute_command(cmd)
        except subprocess.CalledProcessError:
            print(f'''Failed to extract {ppath}''')


    # change permissions to pull the files locally
    cmd = f'''{adb_path} shell "su -c 'chmod -R 777 {savepath}'"'''
    execute_command(cmd)

    Chrome_data = raw_output / "Chrome_files"
    shutil.rmtree(Chrome_data, ignore_errors= True)

    Chrome_data.mkdir(parents= True, exist_ok= True)
    # pull files locally
    cmd = f'''{adb_path} pull {savepath} {raw_output}/'''
    execute_command(cmd)
    logging.debug("Copied Chrome Data successfully")

    import parse_chrome

    try:
        for extracted_data in parse_chrome.parse_all_chrome_data(Chrome_data):
            yield extracted_data
    except DatabaseError:
        logging.warning("Could not find database, skipping chrome data")

def copy_SMS_data(adb_path, raw_output):
    
    # hardcoded path of SMS databases on the mobile phone
    path2SMS = "/data/data/com.android.providers.telephony/databases"
    path2tmpfolder = '/data/local/tmp'
    savepath = path2tmpfolder + '/Message_files'

    # remove preexisting copy in tmp folder on the mobile device
    cmd = f'''{adb_path} shell "su -c 'cd {path2tmpfolder} && rm -r {savepath}'"'''
    execute_command(cmd, exit_on_fail= False) # in case it's a new db we don't want to exit

    # copy db files to tmp folder
    cmd = f'''{adb_path} shell "su -c 'cp -r {path2SMS} {savepath}'"'''
    execute_command(cmd)

    # change permissions to pull the files locally
    cmd = f'''{adb_path} shell "su -c 'chmod -R o+r {savepath}'"'''
    execute_command(cmd)

    SMS_DBs = raw_output / "Message_files"
    shutil.rmtree(SMS_DBs, ignore_errors= True)
    SMS_DBs.mkdir(parents= True, exist_ok= True)

    # pull files locally
    cmd = f'''{adb_path} pull {savepath} {raw_output}/'''
    execute_command(cmd)
    logging.debug("Copied SMS Databases locally")
    
    from parse_sms import parse_from_db
    extracted_sms = parse_from_db(SMS_DBs / "mmssms.db")
    return extracted_sms

def copy_images(adb_path, raw_output):
    
    # hardcoded path of images on the mobile phone
    path2DCIM = "/sdcard/DCIM"
    savepath = raw_output / 'extracted_images'

    # no root is required for images so we can just pull them directly
    cmd = f'''{adb_path} pull {path2DCIM} {savepath}/'''
    execute_command(cmd)
    logging.debug("Copied images locally")

    

def analyze(adb_path, output_dir, raw_output):
    shutil.rmtree(output_dir, ignore_errors= True)
    output_dir.mkdir(parents=True, exist_ok=True)

    try:
        RUNESTONE_extracted_data = decrypt_and_copy_Runestone(adb_path, raw_output)
        for runestone_tuple in RUNESTONE_extracted_data:
            (output_dir / (runestone_tuple[0] + ".json")).write_text(json.dumps(runestone_tuple[1]))
        logging.info("Wrote Runestone data to output")
    except Exception as e:
        logging.warning("Runestone data extraction failed")
        logging.exception(e)
        
    try:
        forest_data = copy_forest(adb_path, raw_output)
        for forest_tuple in forest_data:
            (output_dir / (forest_tuple[0] + ".json")).write_text(json.dumps(forest_tuple[1]))
        logging.info("Wrote forest data to output")
    except Exception as e:
        logging.warning("forest data extraction failed")
        logging.exception(e)

    try:
        chrome_data = copy_chrome_data(adb_path, raw_output)
        for chrome_tuple in chrome_data:
            (output_dir / (chrome_tuple[0] + ".json")).write_text(json.dumps(chrome_tuple[1]))
        logging.info("Wrote chrome data to output")
    except Exception as e:
        logging.warning("chrome data extraction failed")
        logging.exception(e)

    try:
        SMS_extracted_data = copy_SMS_data(adb_path, raw_output)
        (output_dir / (SMS_extracted_data[0] + ".json")).write_text(json.dumps(SMS_extracted_data[1]))
        logging.info("Wrote SMS data to output")
    except Exception as e:
        logging.warning("SMS data extraction failed")
        logging.exception(e)

    logging.debug(f"Copy extracted data to {raw_output.resolve()}")
    logging.debug(f"Store parsed data to {output_dir.resolve()}")


