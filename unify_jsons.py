from pathlib import Path
import logging
import json

def parse_shealth_data(shealth_data):
    key = "com_samsung_health_user__profile_key"
    text_value = "com_samsung_health_user__profile_text__value"
    float_value = "com_samsung_health_user__profile_float__value"
    useless = ["dashboard_config", "iconx_step_calibration", "activity_type"]
    data = {}
    units = {}
    for entry in shealth_data:
        name, val, float_val = entry.get(key, '-'), entry.get(text_value, '-'), entry.get(float_value, '-')
        if name in useless:
            continue
        if val == "-":
            val = float_val
        if name.endswith("_unit"):
            units[name.removesuffix("_unit")] = val
        else:
            data[name] = val
    
    parsed_data = []
    for key in data.keys():
        parsed_data.append({"name": key, "value": data[key], "unit": units.get(key, "-")})

    return parsed_data

def unify_small_jsons(folder):

    data_fields = {
        # the default fields are either a list or a dictionary based on the predefined "schemas"???
        "forest_app_usage": {},
        "keyword_search_terms": [],
        "downloads": [],
        "tabs_and_textures": [],
        "app_usage": [],
        "autofill": [],
        "motion_log": {},
        "forest_grouped_app_usage": {},
        "urls": [],
        "location_log": {},
        "wifi_connection_log": {},
        "shealth_profile": [],
        "SMS_data": [],
        "cookies": [],
        "WhatsApp": {}
    }
    huge_json = {}

    for jsonfile in folder.rglob("**/*.json"):
        filename = jsonfile.name
        if filename == "shealth_profile.json" or filename == "com_samsung_health_user__profile.json":
            huge_json["shealth_profile"] = parse_shealth_data(json.loads(jsonfile.read_text()))
            data_fields.pop("shealth_profile")
        else:
            keyname = filename.removesuffix(".json")
            try:
                data_fields.pop(keyname)
                huge_json[keyname] = json.loads(jsonfile.read_text())
            except KeyError:
                logging.warning(f"{keyname} is not recognized as a known filename")
                pass


    # Add the empty fields for all missing data types
    for data_type in data_fields.keys():
        huge_json[data_type] = data_fields[data_type]
    
    return huge_json

def unify(base_folder):
    folder = Path(base_folder)
    unified_json = unify_small_jsons(folder)
    savepath = Path(base_folder).parent / "mobile_extraction.json"
    savepath.write_text(json.dumps(unified_json))
    return savepath


if __name__ == "__main__":
    unify("./extracted_and_parsed_data")