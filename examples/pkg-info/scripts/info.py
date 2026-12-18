"""Print the latest version and licence of a public npm package."""
import json
import sys
import urllib.request

package = sys.argv[1]
with urllib.request.urlopen(f"https://registry.npmjs.org/{package}/latest", timeout=20) as response:
    data = json.load(response)
print(f"{package}: latest version {data['version']}, licence {data.get('license', 'unknown')}")
