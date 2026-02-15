import json
import sqlite3
import logging
from pathlib import Path
from contextlib import closing
from custom_exceptions import *
from interesting_table import InterestingTable

# database is stored in '/storage/emulated/0/Android/data/com.samsung.android.rubin.app/files/Runestone_Databases' on the phone
# the encrypted versions of the databases are stores in "/data/user/0/com.samsung.android.rubin.app/databases" on the phone

app_usage_table = InterestingTable("app_usage", "_id", ["package_name", "class_name", "start_time", "end_time", "timezone_id"])


def parse_from_db(path_to_Runestone_dbs):
    logging.debug('parsing app usage')
    db_name = "inferenceengine_logging.db"
    path2db = Path(path_to_Runestone_dbs) / db_name
    if not path2db.exists():
        raise DatabaseError(f"Could not find {db_name} database")

    with closing(sqlite3.connect(path2db)) as inferenceengine_logging:
        inferenceengine_logging.row_factory = sqlite3.Row
        with closing(inferenceengine_logging.cursor()) as cur:

            columns_string = ", ".join(app_usage_table.interesting_columns)
            try:
                query = f"select {columns_string} from {app_usage_table.name};"
                res = cur.execute(query)
                data_json = []
                for row in res:
                    data_json.append(dict(row))
                return ("app_usage", data_json)
            except sqlite3.OperationalError:
                logging.warning(f'''Table {app_usage_table.name} not found in DB''')
                raise DatabaseError
                
                

def parse_from_backup(backup_json):
    records = backup_json["records"]
    data_json = []
    for row_ in records:
        row = json.loads(row_)
        data_json.append({key: row[key] for key in app_usage_table.interesting_columns if key in row.keys()})
    return (app_usage_table.name, data_json)