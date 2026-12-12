# Third-party notices

PDF Forensic Suite bundles the following open-source analysis engines:

## PDFiD 0.2.10

- Author: Didier Stevens
- Source: https://DidierStevens.com
- Status: **public domain** ("Source code put in public domain by Didier Stevens, no Copyright").
- File in this repository: `pdfid.py`
- Role: keyword and entropy scanning.

## pdf-parser 0.7.14

- Author: Didier Stevens
- Source: https://DidierStevens.com
- Status: **public domain** ("Source code put in public domain by Didier Stevens, no Copyright").
- File in this repository: `pdf-parser.py`
- Role: object enumeration, stream decoding and structural parsing.

Both tools are included unmodified and are imported as Python libraries. They
are used at the user's own risk, as stated in their headers.

## Application code

The rule engine, JavaScript de-obfuscation, IOC extraction, file-type
profiling, scoring model, web UI and report renderers are original work by
**C207Y**, released under the MIT License (see `LICENSE`).
