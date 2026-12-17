# Black Star · Scam Radar

Inspect a suspicious message for impersonation, urgency, payment requests and suspicious links.

![Running Black Star · Scam Radar interface](docs/interface.webp)

## Run locally

Use Python 3.12. Create and activate a virtual environment in the repository folder.

```sh
python -m pip install -r requirements.txt
python run.py
```

Open [127.0.0.1:8090](http://127.0.0.1:8090/). Stop the server with Ctrl+C before starting another tool on this port. Keep the server on loopback.

## Using Scam Radar

Paste a message without sensitive information and select **Check message**. Review the reasons and the local 30-day summary.

## Data and limitations

The default classifier uses multilingual rules. Link checks can contact external sites. The app records aggregate counts in SQLite. Configuring `ANTHROPIC_API_KEY` enables an external classifier that receives the message and may incur costs.

## Browser check

Classify a synthetic gift-card scam and render the result. To run the included check, install the test dependencies in a clean environment after the steps above and stop the app first.

```sh
python -m pip install playwright
python -m playwright install chromium
python test_browser.py
```

[Black Star suite](https://github.com/kozimateo/blackstar) · [AGPL-3.0](LICENSE)
