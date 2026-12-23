# RiskWise Browser Extension (Manifest V3)

## Installation (Chrome, Edge, Brave, Arc)
1. Open `chrome://extensions` in your browser.
2. Enable **Developer mode** in the top-right corner.
3. Click **Load unpacked** and select this `browser_extension` folder.
4. Click the RiskWise extension icon to verify or customize the Django REST API endpoint URL.

The extension checks top-level navigations and redirects to a warning page after a
threat is detected. A navigation request may already have started by then; RiskWise
does not guarantee that the destination never loads. To reduce sensitive URL
disclosure, the extension removes query strings and fragments before sending
visited URLs to the API. As a result, detections that depend only on query or
fragment contents are unavailable for extension scans. URL paths are still
sent, so avoid using the extension on sites with sensitive path-based links.
