import sys
import json
import sqlite3
import logging
from pathlib import Path
from contextlib import closing
from custom_exceptions import *
from interesting_table import InterestingTable

interesting_tables = [
    InterestingTable("location_log", "time", ["latitude", "longitude", "altitude", "accuracy", "bearing", "speed", "time", "timezone_id"]),
    InterestingTable("motion_log", "time", ["motion_type", "time", "timezone_id"]),
    InterestingTable("wifi_connection_log", "time", ["ssid", "bssid", "connection_type", "time", "timezone_id"])
]

def parse_from_db(path_to_Runestone_dbs):
    db_name = "inferenceengine_logging.db"
    path2db = Path(path_to_Runestone_dbs) / db_name
    if not path2db.exists():
        raise DatabaseError(f"Path: {path2db} does not exist")
    
    with closing(sqlite3.connect(path2db)) as inferenceengine_logging:
        inferenceengine_logging.row_factory = sqlite3.Row
        with closing(inferenceengine_logging.cursor()) as cur:

            # for every interesting table we care about, parse the data from the db and store the resulting json
            for table in interesting_tables:
                try:
                    columns_string = ", ".join(table.interesting_columns)
                    query = f"select {columns_string} from {table.name};"
                    res = cur.execute(query)
                    
                    data_json = {}
                    for row in res:
                        row = dict(row)
                        idx = row.pop(table.indexer_column)
                        data_json[idx] = row
                            
                    yield (table.name, data_json)
                except sqlite3.OperationalError:
                    logging.warning(f'''Table {table.name} not found in DB''')
                    continue


def parse_from_backup(backup_json):
    records = backup_json["records"]
    for t in interesting_tables:
        if t.name == backup_json["table_name"]:
            table = t
            break
    data_json = {}
    for row_ in records:
        row = json.loads(row_)
        idx = row.pop(table.indexer_column)
        data_json[idx] = {key: row[key] for key in table.interesting_columns if key in row.keys()}
    return (table.name, data_json)