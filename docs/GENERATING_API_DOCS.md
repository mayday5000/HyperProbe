# Generating the API documentation

HyperProbe ships a Doxyfile that produces browsable HTML for the whole tree
(headers, C sources, C++ sources and the Markdown docs).

## Prerequisites

- Doxygen 1.9 or newer
  - Debian/Ubuntu: `sudo apt-get install doxygen`
  - Windows: `winget install Doxygen.Doxygen` or the installer from doxygen.nl

## Generate

From the repository root:

```bash
doxygen Doxyfile
```

Output is written to `docs/api/html/`. Open `docs/api/html/index.html` in any browser.

The configuration extracts all entities (`EXTRACT_ALL = YES`), includes static functions, and uses `README.md` as the main page. Graphviz/`dot` is optional; the Doxyfile sets `HAVE_DOT = NO` so documentation builds without it.
