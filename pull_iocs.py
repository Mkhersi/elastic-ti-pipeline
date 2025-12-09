import json
import requests
from config import MISP_URL, MISP_API_KEY, VERIFY_SSL
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def rest_search_attributes(limit=10):
    """
    Fetch attributes from MISP and return them as a Python list.
    Handles the response shape:
        { "response": { "Attribute": [...] } }
    """
    url = f"{MISP_URL}/attributes/restSearch"

    headers = {
        "Authorization": MISP_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    body = {
        "page": 1,
        "limit": limit,
        "returnFormat": "json",
    }

    response = requests.post(url, headers=headers, json=body, verify=VERIFY_SSL)

    if response.status_code != 200:
        print(f"[!] HTTP {response.status_code} from MISP")
        print(response.text)
        return []

    data = response.json()

    # Expected format: { "response": { "Attribute": [...] } }
    if (
        isinstance(data, dict)
        and "response" in data
        and isinstance(data["response"], dict)
        and "Attribute" in data["response"]
        and isinstance(data["response"]["Attribute"], list)
    ):
        return data["response"]["Attribute"]

    # Fallback
    print("[!] Unexpected MISP response structure:")
    print(json.dumps(data, indent=2)[:1000])
    return []


def normalize_misp_attribute(attr: dict) -> dict:
    """
    Convert a raw MISP attribute dict into a clean IOC structure.
    """
    def safe_int(x):
        try:
            return int(x)
        except Exception:
            return None

    # Extract tags if present
    tag_list = []
    if "Tag" in attr and isinstance(attr["Tag"], list):
        for t in attr["Tag"]:
            if isinstance(t, dict) and "name" in t:
                tag_list.append(t["name"])

    return {
        "ioc_value": attr.get("value"),
        "ioc_type": attr.get("type"),
        "category": attr.get("category"),
        "event_id": safe_int(attr.get("event_id")),
        "timestamp": safe_int(attr.get("timestamp")),
        "to_ids": bool(attr.get("to_ids")),
        "source": "MISP",
        "tags": tag_list,
    }


def search_misp_ioc(value: str, type_hint: str | None = None, limit: int = 5) -> list[dict]:
    """
    Search MISP for a specific IOC (value) and return a list of
    enriched context dicts for that IOC.
    """
    url = f"{MISP_URL}/attributes/restSearch"

    headers = {
        "Authorization": MISP_API_KEY,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    body: dict = {
        "value": value,
        "returnFormat": "json",
        "limit": limit,
    }

    if type_hint:
        body["type"] = type_hint

    try:
        response = requests.post(url, headers=headers, json=body, verify=VERIFY_SSL)
    except Exception as e:
        print(f"[!] Error talking to MISP for value={value}: {e}")
        return []

    if response.status_code != 200:
        print(f"[!] HTTP {response.status_code} from MISP for value={value}")
        print(response.text[:1000])
        return []

    data = response.json()
    resp_obj = data.get("response")

    def safe_int(x):
        try:
            return int(x)
        except Exception:
            return None

    results: list[dict] = []

    if isinstance(resp_obj, dict):
        events = [resp_obj]
    elif isinstance(resp_obj, list):
        events = resp_obj
    else:
        print("[!] Unexpected MISP response structure for IOC search:")
        print(json.dumps(data, indent=2)[:1000])
        return []

    for item in events:
        attrs = item.get("Attribute", [])
        event = item.get("Event", {})

        # Event-level tags
        event_tags = []
        if isinstance(event.get("Tag"), list):
            for t in event["Tag"]:
                if isinstance(t, dict) and "name" in t:
                    event_tags.append(t["name"])

        for attr in attrs:
            if attr.get("value") != value:
                continue

            # Attribute-level tags
            attr_tags = []
            if isinstance(attr.get("Tag"), list):
                for t in attr["Tag"]:
                    if isinstance(t, dict) and "name" in t:
                        attr_tags.append(t["name"])

            tags = sorted(set(attr_tags + event_tags))

            ctx = {
                "ioc_value": attr.get("value"),
                "ioc_type": attr.get("type"),
                "category": attr.get("category"),
                "event_id": safe_int(attr.get("event_id") or event.get("id")),
                "event_info": event.get("info"),
                "event_date": event.get("date"),
                "threat_level_id": event.get("threat_level_id"),
                "to_ids": bool(attr.get("to_ids")),
                "source": "MISP",
                "tags": tags,
            }
            results.append(ctx)

    return results


def print_attributes(attributes, max_items=10):
    """
    Print a clean summary of attributes.
    """
    if not attributes:
        print("No attributes returned.")
        return

    print(f"Total attributes returned: {len(attributes)}")
    print(f"Showing up to first {max_items}:\n")

    for i, attr in enumerate(attributes[:max_items], start=1):
        attr_type = attr.get("type", "unknown")
        value = attr.get("value", "")
        category = attr.get("category", "N/A")
        event_id = attr.get("event_id", "N/A")
        timestamp = attr.get("timestamp", "N/A")
        to_ids = attr.get("to_ids", False)

        print(f"[{i}] {attr_type} | value={value}")
        print(f"    category={category} event_id={event_id} to_ids={to_ids} ts={timestamp}")
        print()


if __name__ == "__main__":
    attrs = rest_search_attributes(limit=50)
    clean = [normalize_misp_attribute(a) for a in attrs]

    print("\n=== Normalized IOC Output ===")
    for item in clean:
        print(item)
