---
name: photo-metadata
description: Inspect and remove hidden photo and video metadata (EXIF GPS location, camera serial numbers, owner names, capture dates, captions, XMP and IPTC) on this device. Use when the user asks what a photo reveals, wants to strip or clean metadata, is preparing images for a website, repository, app store or social post, or MetaScraper reports a photo carrying metadata.
---

# Photo and video metadata

Photos often carry far more than pixels: exact GPS coordinates, the phone's serial number, the owner's name, timestamps and editing history. MetaScraper inspects and removes this on the user's device.

## What happens automatically

- When you open an image with Read, MetaScraper hands you a metadata-free copy. You see the same pixels, but GPS and names never reach the model.
- A commit or push that would publish photos carrying location, names or device identity is stopped with the files listed.
- New photos that carry metadata are announced as they appear in the project.

## Tools

- `media_inspect` (one file): which categories are present (location, names and owners, device identity, dates, captions, hidden extras, software) and the field names. Values such as coordinates are not returned. To see them, the user can run `metascraper inspect <file>` in their own terminal or use the dashboard.
- `media_scan` (a folder): lists photos carrying sensitive metadata.
- `media_strip` (files): lossless removal. Pixels are not re-encoded. Colour profile and orientation are kept so photos don't shift colour or rotate. Each result is re-inspected and marked `verified`. Rewrites in place unless `out` is given for a single file.

JPEG, PNG, WebP and GIF are built in. HEIC, AVIF, TIFF and video need ExifTool; if it is missing, say so and give the install link (https://exiftool.org).

## How to respond

- "What does this photo reveal?" → `media_inspect`, then explain in plain words what each category means for the user ("anyone with the file can see where it was taken").
- "Clean these" or "prepare for publishing" → `media_strip`, then report what was removed and that results were verified.
- "Is this safe to share?" → inspect and explain. Don't clean without being asked.
- Stripping metadata doesn't hide what is visible in the picture (faces, street signs, screens). Mention this when relevant.
