# wrapper script to run other smaller scripts for data
import os
import sys
import logging
import argparse
from gooey import Gooey, GooeyParser
from pathlib import Path
from unify_jsons import unify
import adb_extraction_scripts
import android_backup_decryption_scripts
from contextlib import contextmanager
from pathlib import PosixPath, WindowsPath

USE_GUI = "--nogui" not in sys.argv

def resource_path(relative_path):
    """ Get absolute path to resource, works for dev and PyInstaller """
    try:
        base_path = sys._MEIPASS
    except AttributeError:
        base_path = os.path.abspath(".")
    return os.path.join(base_path, relative_path)

@contextmanager
def cd(new_dir):
    prev_dir = Path.cwd()
    os.chdir(new_dir)
    try:
        yield
    finally:
        os.chdir(prev_dir)

if sys.platform == "win32":             
    pathtype = WindowsPath
else:
    pathtype = PosixPath

def backup_extraction(path2backup, output_folder, raw_output_folder, PIN, extract_images):
    logging.info('Extracting from backup')
    android_backup_decryption_scripts.analyze(path2backup, output_folder, raw_output_folder, PIN, extract_images)

def adb_extraction(path2adb, output_folder, raw_output_folder):
    logging.info('Extracting from adb')
    adb_extraction_scripts.analyze(path2adb, output_folder, raw_output_folder)


'''
program_icon.png
success_icon.png
running_icon.png
loading_icon.gif
config_icon.png
error_icon.png'''

@Gooey(
    #advanced= False,                                    # toggle whether to show advanced config or not 
    program_name= "Digital Forensics Extensions",       # Defaults to script name
    program_description= "TENSOR Digital Forensics Extensions tool for extracting data from mobile device backups",
    default_size=(920, 600),   # starting size of the GUI

    image_dir= resource_path("assets"),
    header_height= 100,
)
def main():
    parser_ = GooeyParser(description= 'Tool for data extraction from mobile devices using a device backup')

    parser = parser_.add_argument_group("") # "Hacky" way to remove "options" from the top

    parser.add_argument('-b', '--backup_path', metavar= "Backup Path", widget= "DirChooser", type= pathtype, action= 'store', required= True, help= 'Select the backup directory from where data will be extracted')
    parser.add_argument('-i', '--image_extraction', metavar= "Enable image extraction", action= 'store_true', default= True, help= "Extraction of images (large quantity of images might slow down the extraction process)")
    parser.add_argument('-v', '--verbose', metavar= "Enable verbose logging", action= 'store_true', default= True, help= "Increase verbosity of logging messages")

    args = parser_.parse_args()

    verbose = args.verbose
    #verbose = True

    if verbose:
        logging.basicConfig(format='%(levelname)s: %(message)s', stream= sys.stdout, level= logging.DEBUG)
    else:
        logging.basicConfig(format='%(levelname)s: %(message)s', stream= sys.stdout, level= logging.INFO)
    # disable debug messages for requests
    logging.getLogger('requests').setLevel(logging.WARNING)

    backup = args.backup_path
    if not backup.exists():
        logging.error(f"backup file not found at {backup}")
        sys.exit(1)
    
    # raw_output = args.raw_output
    raw_output = pathtype(".")
    target_dir = Path(raw_output).absolute() / ("extracted_" + Path(backup).name)
    target_dir.mkdir(exist_ok=True)

    #output = args.output
    output = pathtype("./extracted_and_parsed_data")

    #pin = args.pin
    pin = ''

    with cd(target_dir):
        backup_extraction(backup.resolve(), output, target_dir, pin, args.image_extraction)

    logging.info("extraction complete")
    with cd(target_dir):
        savepath = unify(output)
        logging.info(f"Extracted mobile data has been stored in {savepath.name}")

def no_gui_main():
    parser = argparse.ArgumentParser(description= 'tool for data extraction from mobile devices using either a backup or an adb connection')

    parser.add_argument('-v', '--verbose', action= 'store_true', default= False, help= 'enable more verbose logging messages')

    subparsers = parser.add_subparsers(help= 'tool mode of operation', dest= "subcommand", required= True)

    # backup options
    parser_backup = subparsers.add_parser('backup', description= 'data extraction from backup')
    parser_backup.add_argument('-b', '--backup_path', type= pathtype, action= 'store', required= True, help= 'path of backup from which data is to be extracted')
    parser_backup.add_argument('-o', '--output', type= pathtype, action= 'store', default= './extracted_and_parsed_data', help= 'output folder for extracted and processed data')
    parser_backup.add_argument('-r', '--raw_output', type= pathtype, action= 'store', default= '.', help= 'output folder for raw unprocessed extracted data')
    parser_backup.add_argument('-p', '--pin', type= str, action= 'store', default= '', help= "PIN in case the backup is encrypted")
    parser_backup.add_argument('-i', '--image_extraction', action= 'store_true', default= False, help= "optional extraction of images (might be slow in case there are a lot of images stored)")


    # adb options
    parser_adb = subparsers.add_parser('adb', description= 'data extraction from adb connection')
    parser_adb.add_argument('-a', '--adb_path', type= pathtype, action= 'store', required= True, help= 'path to adb executable')
    parser_adb.add_argument('-o', '--output', type= pathtype, action= 'store', default= "./extracted_and_parsed_data", help= 'output folder for extracted and processed data')
    parser_adb.add_argument('-r', '--raw_output', type= pathtype, action= 'store', default= '.', help= 'output folder for raw unprocessed extracted data')

    
    args = parser.parse_args()
    if args.verbose:
        logging.basicConfig(format='%(levelname)s: %(message)s', stream= sys.stdout, level= logging.DEBUG)
    else:
        logging.basicConfig(format='%(levelname)s: %(message)s', stream= sys.stdout, level= logging.INFO)
    # disable debug messages for requests
    logging.getLogger('requests').setLevel(logging.WARNING)

    if args.subcommand == 'adb':
        adb = args.adb_path
        if not adb.exists():
            logging.error(f"adb not found at {adb}")
            sys.exit(1)
        target_dir = Path(args.raw_output).absolute() / ("extracted_" + Path(backup).name)
        target_dir.mkdir(exist_ok=True)
        adb_extraction(adb.resolve(), args.output, target_dir)
    elif args.subcommand == 'backup':
        backup = args.backup_path
        if not backup.exists():
            logging.error(f"backup file not found at {backup}")
            sys.exit(1)
        
        target_dir = Path(args.raw_output).absolute() / Path(backup).name
        target_dir.mkdir(exist_ok=True)

        with cd(target_dir):
            backup_extraction(backup.resolve(), args.output, target_dir, args.pin, args.image_extraction)

    logging.info("extraction complete")
    with cd(target_dir):
        savepath = unify(args.output)
        logging.info(f"Extracted mobile data has been stored in {savepath.name}")


if __name__ == "__main__":
    USE_GUI = "--nogui" not in sys.argv
    if USE_GUI:
        main()
    else:
        no_gui_main()


# pyinstaller --clean --onefile --add-data "assets;assets" .\data_extraction_tool.py