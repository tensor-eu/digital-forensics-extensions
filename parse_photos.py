import sys
import json
import logging
from pathlib import Path
from base64 import b64encode
from custom_exceptions import *

def parse_images(path2img_folder):
    # in the path2img directory there are 2 folders, one with the actual images, and another that contains the json "PHOTO_INFO.json" with information about the images
    PHOTO_INFO = path2img_folder / "SmartSwitch" / "OtgBackupTemp" / "PHOTO" / "PHOTO_INFO.json"
    if not PHOTO_INFO.exists():
        raise BackupFileNotFoundError("Necessary PHOTO_INFO.json not found in the backup")
    info_json = json.loads(PHOTO_INFO.read_text())
    number_of_imgs = info_json["count"]
    logging.debug(f"Extracting {number_of_imgs} images ...")
    for imgfile in info_json["files"]:
        imgpath = imgfile["FilePath"]
        if not imgpath.startswith("/mnt/sdcard/"):
            continue
        
        imgpath = Path(imgpath.removeprefix("/mnt/sdcard/"))
        imgpath = path2img_folder / imgpath
        if not imgpath.exists():
            if not all(part in imgpath.parts for part in ["Photo", "Android", "media", "com.whatsapp", "WhatsApp", "Media", "WhatsApp Images"]):
                logging.debug(f"Image at {imgpath} not found in backup")
            continue
        imgdata = imgpath.read_bytes()
        yield (imgfile["FileName"], imgdata)
