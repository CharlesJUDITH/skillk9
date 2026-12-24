import json
import os
import sys
import urllib.parse
import urllib.request

API = "https://api.open-meteo.com/v1/forecast"
GEO = "https://geocoding-api.open-meteo.com/v1/search"
key = os.environ.get("OPEN_METEO_API_KEY")  # optional, for the commercial tier

city = sys.argv[1] if len(sys.argv) > 1 else "Toronto"
geo = json.load(urllib.request.urlopen(f"{GEO}?{urllib.parse.urlencode({'name': city, 'count': 1})}"))
place = geo["results"][0]
q = {"latitude": place["latitude"], "longitude": place["longitude"], "hourly": "temperature_2m", "forecast_days": 1}
if key:
    q["apikey"] = key
print(json.load(urllib.request.urlopen(f"{API}?{urllib.parse.urlencode(q)}"))["hourly"])
