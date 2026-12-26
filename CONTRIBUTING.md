# Contributing
Most wanted: lab verification of Windows, macOS, cloud and network commands.

1. Edit `data/recipes.py` or `data/mappings.py` (never the generated files in `docs/`).
2. Run `python3 tools/build.py ...` and `python3 -m unittest discover -s tests`.
3. In the pull request give the OS or platform version, the tool version and what the command produced. Remove all real host names, users, IPs and secrets.
