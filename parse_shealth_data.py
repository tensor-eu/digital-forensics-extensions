import sys
import json
import gzip
import sqlite3
import logging
import datetime
from pathlib import Path
from base64 import b64decode
from contextlib import closing
from custom_exceptions import *
from interesting_table import InterestingTable

def decompress_jsonBlob(jsonBlob):
    decompressed_data = json.loads(gzip.decompress(jsonBlob).decode())
    return decompressed_data

interesting_tables = [
    InterestingTable("com_samsung_health_user__profile", "com_samsung_health_user__profile_key", ["com_samsung_health_user__profile_key", "com_samsung_health_user__profile_text__value", "com_samsung_health_user__profile_float__value"]),
    # maybe add com_samsung_shealth_report_content, but probably not, doesn't have such useful information
]

def parse_from_db(path2db):
    if not path2db.exists():
        raise DatabaseError(f"Path: {path2db} does not exist")
    
    with closing(sqlite3.connect(path2db)) as db:
        db.row_factory = sqlite3.Row
        with closing(db.cursor()) as cur:
            
            # for every interesting table we care about, parse the data from the db and store the resulting json
            for table in interesting_tables:
                try:
                    columns_string = ", ".join(table.interesting_columns)
                    query = f"select {columns_string} from {table.name};"
                    res = cur.execute(query)

                    shealth_data = []
                    for row in res:
                        rowdict = {k: v for k, v in dict(row).items() if v}
                        shealth_data.append(rowdict)
                    yield (table.name, shealth_data)
                except sqlite3.OperationalError:
                    logging.warning(f'''Table {table.name} not found in DB''')
                    continue

