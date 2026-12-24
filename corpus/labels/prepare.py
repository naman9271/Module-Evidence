import hashlib
import json
import re
import sys
import zipfile

NAME = re.compile(r"(licen[cs]e|copying)", re.IGNORECASE)
SOURCE = re.compile(r"\.(go|sh|json|yaml|yml)$", re.IGNORECASE)

BSD_START = "redistribution and use in source and binary forms, with or without modification, are permitted"

PHRASES = [
    ("MIT", ["permission is hereby granted, free of charge, to any person obtaining a copy", "the above copyright notice and this permission notice shall be included"]),
    ("MIT-0", ["permission is hereby granted, free of charge, to any person obtaining a copy", "!the above copyright notice and this permission notice shall be included"]),
    ("ISC", ["permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted"]),
    ("ISC", ["permission to use, copy, modify, and distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies"]),
    ("BSD-3-Clause", [BSD_START, "be used to endorse or promote products derived from"]),
    ("BSD-2-Clause", [BSD_START, "!be used to endorse or promote products derived from"]),
    ("MPL-2.0", ["mozilla public license version 2.0", "means covered software of a particular contributor"]),
    ("BUSL-1.1", ["business source license 1.1"]),
    ("WTFPL", ["do what the fuck you want to public license"]),
    ("Apache-2.0", ["apache license", "terms and conditions for use, reproduction, and distribution"]),
    ("Apache-2.0", ["licensed under the apache license version 2.0"]),
]


def normalise(text):
    text = re.sub(r"(?m)^\s*(//|#|\*|>)+", " ", text)
    return re.sub(r"[\s*]+", " ", text).lower().replace("license, version", "license version")


def identify(text):
    text = normalise(text)
    found = set()
    for name, phrases in PHRASES:
        if all((p[1:] not in text) if p.startswith("!") else (p in text) for p in phrases):
            found.add(name)
    return sorted(found)


def main(corpus, archives):
    labels = []
    for module in json.load(open(corpus, encoding="utf-8"))["modules"]:
        prefix = f"{module['path']}@{module['version']}/"
        for archive in archives:
            with zipfile.ZipFile(archive) as z:
                names = z.namelist()
                if not names or not names[0].startswith(prefix):
                    continue
                for name in sorted(names):
                    file = name[len(prefix):]
                    base = file.split("/")[-1]
                    if not NAME.search(base) or SOURCE.search(base):
                        continue
                    data = z.read(name)
                    ids = identify(data.decode("utf-8", "replace"))
                    labels.append({
                        "path": module["path"],
                        "version": module["version"],
                        "file": file,
                        "sha256": "sha256:" + hashlib.sha256(data).hexdigest(),
                        "identifiers": ids,
                        "uncertain": not ids,
                    })
    json.dump({"prepared_by": "corpus/labels/prepare.py", "reviewed_by": "", "labels": labels}, sys.stdout, indent=2, ensure_ascii=False)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2:])
