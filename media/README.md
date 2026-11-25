# media/

Photos, screenshots and material for posts (Elektor Labs updates, LinkedIn and similar).
Everything in this directory is public once pushed.

    media/
      photos/    photos of the hardware, one file per shot
      screens/   e-paper screenshots, renders, GIFs and mockups chosen for publication;
                 made from the real frame buffer with firmware/tools/screens.py
                 (scripts in screens/scripts/, demo vault only)
      social/    one directory per post: YYYY-MM-DD_topic/ with post.md and the images used

Naming: YYYY-MM-DD_short-description.ext, lower case, words joined with "-",
for example 2026-11-22_test-fw-v0.2.jpg.

Before adding a photo:

- Remove EXIF metadata (GPS position, phone model). For example:
  python3 -c "from PIL import Image; im=Image.open('in.jpg'); im.save('out.jpg', quality=90)"
  or: exiftool -all= photo.jpg
- Check the background: no screens with private data, documents, faces or the room
  around the desk.
- Never photograph the display while it shows a real secret (password, TOTP seed, PIN grid in use).
- Keep files reasonably small: about 1600 px on the long side, JPEG quality 85-90, under 1 MB.
  Keep full-resolution originals outside the repository.

A post in social/ contains post.md (the text, platform, date published, link) and the
images exactly as posted, so the same material can be reused for the Elektor Labs page and the
final contest documentation.
