# SQLi-Bulk (Save Requests to TXT — Burp Suite Extension)

A Jython-based Burp Suite extension (`TXT Generator`) that automatically captures scoped HTTP requests to individual `.txt` files for downstream bulk analysis (e.g., `sqlmap -r` or `sqlmap -m`).

## Features

- **Custom Burp Tab (`TXT Generator`):** Configure the output directory (`burp_requests` by default), target host scope filter, and start/stop capture live.
- **Static Asset Filtering:** Skips noisy static/media extensions (`.xml`, `.js`, `.svg`, `.otf`, `.jpg`, `.jpeg`, `.png`, `.gif`, `.bmp`, `.ico`, `.tiff`, `.txt`).
- **Per-Host Request Export:** Saves each captured request cleanly as `request_<index>_<host>.txt`.
- **Progress Indicator:** Displays saved request count and progress directly in the extension tab.

## Installation (Burp Suite + Jython)

1. Download the **Jython Standalone JAR** and configure it in **Burp Suite → Extensions → Extension Settings → Python Environment**.
2. Save `req2txt_v6.txt` as `req2txt_v6.py` (or select `req2txt_v5.py`).
3. Go to **Extensions → Installed → Add**, choose **Extension type: Python**, and select the file.
4. Open the **TXT Generator** tab, set your output directory and optional target host scope, and click **Save Configuration**.

## Repository Files

- `req2txt_v6.txt` — Latest version (`TXT Generator` tab, host scope filter, static-extension filter)
- `req2txt_v1.py` – `req2txt_v5.py` — Earlier iterations

## Disclaimer

For authorized application security testing and educational use only.

## License

[MIT](LICENSE)
