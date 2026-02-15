import json
import sqlite3
import logging
from pathlib import Path
from contextlib import closing
from custom_exceptions import *

# dbs are located in "/data/data/com.samsung.android.forest/databases/" on the phone

def parse_forest(path2db):
    # eventId, timeStamp, eventType, className, instanceId, pkgId, name
    db = path2db / "dwbCommon.db"
    if not db.exists():
        # TODO: pass error msg as arg to exception
        raise DatabaseError("Could not find database for forest app usage data")
    with closing(sqlite3.connect(db)) as con:
        con.row_factory = sqlite3.Row
        with closing(con.cursor()) as cur:
            try:
                res = cur.execute("""
            select name, className, timeStamp, eventType from usageEvents join foundPackages on usageEvents.pkgId = foundPackages.pkgId;
            """)
            except sqlite3.OperationalError:
                raise DatabaseError("Could not find table for forest app usage data")

            active_apps = [] # stores tuples of the form (name, className, startTime, endTime)
            classNames2name_dict = {}
            for row in res:

                if row["eventType"] == 1: # value for ACTIVITY_RESUMED event
                    if len(active_apps) > 1:
                        if len(active_apps[-1]) == 3: # endTime not registered, likely due to phone crash
                            active_apps[-1] = tuple(active_apps[-1] + [active_apps[-1][-1] + 1])
                    active_apps.append(list(row)[:-1])
                    classNames2name_dict[row['className']] = row['name']
                elif row['eventType'] == 2: # value for ACTIVITY_PAUSED event
                    if len(active_apps) == 0: # first event in DB is for a PAUSED event
                        continue
                    last = active_apps[-1]
                    curr = list(row)[:-1]
                    if len(last) == 3 and last[1] != curr[1]: # an activity X STOPPED, while activity Y was ongoing(or at least the last event was RESUME Y)
                        active_apps[-1] = tuple(last + [last[-1] + 1])
                        active_apps.append(tuple(curr[:2] + [curr[-1] - 1] + [curr[-1]]))
                        continue
                    elif len(last) == 3:
                        active_apps[-1] = tuple(last + [curr[-1]])
                    else: # activity STOPPED before the event for RESUME had been emitted
                        active_apps.append(tuple(curr[:2] + [curr[-1] - 1] + [curr[-1]]))
            if len(active_apps[-1]) == 3:
                active_apps[-1] = active_apps[-1] + [active_apps[-1][-1] + 1]

    active_apps_json = {} # use className of activity as key, value is array with tuples (startTime, endTime)
    for aa in active_apps:
        active_apps_json.setdefault(aa[1], [])
        active_apps_json[aa[1]].append(aa[-2:])

    group_by_name_json = {} # some classNames are part of the same activity name, so group by that 
    curr = active_apps[0][0]
    startTime = active_apps[0][2]
    active_apps = active_apps[1:]
    for i, aa in enumerate(active_apps):
        if aa[0] != curr:
            group_by_name_json.setdefault(curr, [])
            group_by_name_json[curr].append((startTime, active_apps[i-1][3]))
            curr = aa[0]
            startTime = aa[2]
    group_by_name_json.setdefault(curr, [])
    group_by_name_json[curr].append((startTime, active_apps[-1][3]))

    return active_apps_json, group_by_name_json
