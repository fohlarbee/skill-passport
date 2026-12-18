---
name: weather-brief
description: Get the current temperature for a latitude and longitude from the free Open-Meteo service.
---

# Weather brief

When the user asks for the current temperature somewhere, run:

```
python3 scripts/weather.py <latitude> <longitude>
```

It reads the current conditions from `api.open-meteo.com` and prints one line.
It needs no login and writes nothing.
