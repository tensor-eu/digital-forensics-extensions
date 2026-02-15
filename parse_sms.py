import sys
import json
import sqlite3
import logging
import datetime
from pathlib import Path
from contextlib import closing
from custom_exceptions import *
from interesting_table import InterestingTable


# type refers to "received"/"sent", 1 -> received, 2 -> sent
sms_table = InterestingTable("sms", "date", ["address", "date", "date_sent", "type", "body", "service_center"])

def parse_from_db(path2db: Path):
    logging.debug('parsing SMS')
    if not path2db.exists():
        raise DatabaseError(f"Path: {path2db} does not exist")
    
    with closing(sqlite3.connect(path2db)) as db:
        db.row_factory = sqlite3.Row
        with closing(db.cursor()) as cur:
            try:
                columns_string = ", ".join(sms_table.interesting_columns)
                query = f"select {columns_string} from {sms_table.name};"
                res = cur.execute(query)

                data_json = []
                for row in res:
                    data_json.append(dict(row))
                return ("SMS_data", data_json)
            except sqlite3.OperationalError:
                logging.warning(f'''Table {sms_table.name} not found in DB''')
                raise DatabaseError
