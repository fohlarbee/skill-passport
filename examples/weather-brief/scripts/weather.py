"""Print the current temperature for a latitude and longitude, from Open-Meteo."""
import json
import sys
import urllib.request

latitude, longitude = sys.argv[1], sys.argv[2]
url = f"https://api.open-meteo.com/v1/forecast?latitude={latitude}&longitude={longitude}&current=temperature_2m"
with urllib.request.urlopen(url, timeout=20) as response:
    current = json.load(response)["current"]
print(f"{latitude}, {longitude}: {current['temperature_2m']} °C at {current['time']}")
