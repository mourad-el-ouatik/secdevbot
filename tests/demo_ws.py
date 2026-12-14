"""Test du WebSocket. L'API doit tourner avec le même SECDEVBOT_TOKEN."""
import asyncio
import json
import os
import urllib.request

import websockets

TOKEN = os.environ["SECDEVBOT_TOKEN"]


async def main():
    request = urllib.request.Request(
        "http://127.0.0.1:5000/api/analyses",
        data=json.dumps({"dockerfile": "tests/samples/Dockerfile"}).encode(),
        headers={"Content-Type": "application/json", "x-token": TOKEN})
    analysis_id = json.load(urllib.request.urlopen(request))["analysis_id"]
    async with websockets.connect(f"ws://127.0.0.1:5000/api/ws/{analysis_id}") as ws:
        await ws.send(TOKEN)
        async for message in ws:
            print(message)


asyncio.run(main())
