# CSAF 2.0 offline importer

The repository includes a deterministic importer for operator-supplied CSAF 2.0
JSON documents. It does not download advisories, access external services, execute
scanners, contact OT/ICS devices, or modify the curated vulnerability catalog.

## Usage

Validate a local document without writing an import:

    python -m scripts.import_csaf path/to/advisory.json --check-only

Write a canonical indexed JSON record:

    python -m scripts.import_csaf path/to/advisory.json --output imports/advisory.csaf-import.json

Without --output, canonical JSON is written to stdout. The command refuses to
overwrite its input file.

Append a validated advisory revision to a local, immutable history store:

    python -m scripts.import_csaf path/to/advisory.json --store-dir imports/csaf-history

Record an operator-reported retrieval time and HTTPS source URL (without fetching
the URL):

    python -m scripts.import_csaf path/to/advisory.json --store-dir imports/csaf-history \\
      --retrieved-at 2026-11-01T15:30:00-04:00 \\
      --source-url https://vendor.example/advisories/ADV-2026-01

`--output` and `--store-dir` are mutually exclusive. `--check-only` validates
without writing and cannot be combined with `--store-dir`.

## Revision storage and identity

The optional revision store is local and append-only. Advisory identity is the
pair of the CSAF publisher namespace and `document.tracking.id`; the identity
pair is hashed for its directory name. Each imported source document is
canonicalized as JSON and SHA-256 hashed; that digest is the immutable revision
filename. The stored record contains the complete import plus storage metadata.
No separate mutable "current" pointer or manifest is maintained.

- Re-importing identical canonical source content returns `duplicate` and does
  not rewrite the stored file when any supplied raw capture and retrieval
  metadata match the immutable record.
- If the same canonical revision is presented with different raw bytes or
  different operator-reported retrieval metadata, the import is rejected and
  the existing history is preserved.
- A different `tracking.version` is appended as another revision.
- A different source document using an already stored version is rejected.
  Existing evidence is retained and the conflict requires manual review.
- Version labels are opaque strings. The store does not compare them
  lexically/numerically, select a latest version, infer chronology, or decide
  which assessment is authoritative.
- Publisher namespace is part of identity, so identical tracking IDs from
  different namespaces do not collide.
- A per-advisory lock serializes writers. A lock left by an interrupted process
  is not removed automatically; inspect the owner and active processes before
  manually removing a stale lock directory.
- Files are published using a same-directory hard link from a flushed
  temporary file. Use a local filesystem that supports hard links. Treat the
  store as single-host local state; do not share it over an unverified network
  filesystem.

### Exact local source capture

When the CLI imports a file with `--store-dir`, it captures the exact UTF-8
input bytes read by the importer in a content-addressed `*.source` sidecar
inside the advisory's history directory. The corresponding revision record
adds a `revision_store.source_capture` object containing:

- `capture_method: local_file_import`;
- `captured_at`: the local UTC timestamp when this importer captured the file;
- `source_file_name`: the input basename, without a local directory path;
- `source_bytes_sha256` and `source_bytes_size`: the digest and byte length
  of the exact captured file;
- `snapshot_file`: the content-addressed sidecar filename.

When both `--retrieved-at` and `--source-url` are supplied with
`--store-dir`, the revision also records `revision_store.source_retrieval`:

- `retrieved_at`: the operator-reported retrieval time, normalized to UTC;
  the input must include a known explicit offset (not RFC 3339 `-00:00`) and
  may include up to six fractional-second digits;
- `source_url`: the operator-reported HTTPS advisory URL;
- `provenance: operator_asserted`: an explicit statement that these retrieval
  details were supplied by the operator, not observed or verified by the importer.

The two retrieval arguments must be supplied together and require
`--store-dir`. The URL is metadata only: the importer does not request it,
resolve it, verify its certificate, compare the returned content or establish
that the operator's timestamp is accurate. Query strings, fragments and URL
credentials are rejected to avoid recording potentially sensitive URL material.
The retrieval metadata must exactly match when a stored canonical revision is
re-imported; a different assertion is rejected rather than silently replacing
the immutable record.

Input files are limited to 10 MiB. The separate `revision_store.source_sha256`
continues to identify the canonical JSON source document. This distinction
allows the verifier to validate both the exact input bytes and the parsed
document retained in `source_document`. The read-only store inspector verifies
the sidecar digest, size and parsed content, and reports missing, corrupt or
unreferenced snapshots as errors. Existing revisions created before this
capture metadata was introduced remain valid canonical-source records; they
are not rewritten or silently upgraded by a duplicate import. A later
import that supplies capture metadata for a legacy revision without an existing
matching raw snapshot is rejected; it does not retroactively claim that the
legacy bytes were captured.

`captured_at` is a local import/capture timestamp. It is distinct from the
optional operator-reported `source_retrieval.retrieved_at`. Publisher-declared
release dates remain in the CSAF `document.tracking` fields and are not
substituted for either timestamp. Neither local nor operator-reported
timestamps establish vendor authenticity or prove when an upstream server
served the file. No signature verification is implied by either hash.

The store is an evidence-retention mechanism, not a vendor signature verifier,
trust-ranking engine, vulnerability catalog updater, or asset applicability
engine. It does not fetch sources or modify existing history. The append-only
guarantee is enforced by this importer, not by filesystem WORM controls: an
administrator with write access can still alter or delete files. Restrict
directory permissions and maintain independent backups when stronger
retention guarantees are required. SHA-256 checks detect content/index
inconsistency; they do not authenticate the publisher or make the store
tamper-proof against an administrator who can rewrite both data and metadata.

## Preservation contract

The import retains the complete source document in source_document, including
the whole document object and its tracking metadata, publisher, product tree,
vulnerabilities, unknown fields and publisher extensions. It also creates ordered
indexes for product definitions, branch paths, product groups, product
relationships and vulnerability product-status references. Product identification
helpers (CPE, PURL, model numbers, SKUs, hashes, serial numbers and other supplied
fields) remain in their original product definitions.

CSAF product status values are preserved as CSAF data. The importer does not map
them to the platform's asset-level applicability states and never sets
automatic_applicability to true. A product status statement is not sufficient to
conclude that an inventoried asset is affected without the separate identity and
version evaluation already implemented by the platform. Non-standard status keys
and vendor-specific extensions remain in the untouched source document;
known_not_fixed, if supplied as an extension, is recorded as an extension rather
than claimed as a standard CSAF 2.0 status.

## Integrity checks and limits

The runtime importer enforces the CSAF 2.0 version marker, the document
category boundary pattern, required publisher fields and publisher category,
the tracking status vocabulary and RFC 3339 date-time syntax for tracking and
revision-history dates. Optional vulnerability discovery/release dates are
checked when supplied. It also enforces required document/tracking fields,
product-status requirements for csaf_security_advisory and csaf_vex, unique
product and product-group IDs, product/group references, relationship references
and relationship-cycle checks. Relationship cycle detection is iterative and
does not depend on Python recursion depth. It checks the standard product-status
buckets for duplicate references and contradictory product states, permits
recommended products to overlap another status group, checks for duplicate CVSS
family/version assignments per product, and checks product references used by
scores, flags, threats and remediations. It exposes CVE, CWE, scores/vectors,
acknowledgments, involvements, dates, notes, references and remediations in the
indexed vulnerability record while retaining the original source verbatim. It
rejects duplicate JSON object keys, non-standard JSON constants, and floating-
point values that overflow to infinity (including exponent notation such as
1e999).

The repository test suite validates the primary-source extracts against the
vendored OASIS CSAF 2.0 JSON Schema. To keep validation offline, nested FIRST
CVSS references are resolved by minimal local contracts for version, vector
prefix and base score; these are not full copies of the FIRST CVSS schemas.
The importer itself remains a deterministic structural and relationship-integrity
validator and does not run JSON Schema validation at runtime or implement every
CSAF conformance test.
It does not recalculate CVSS values, translate version ranges, resolve URLs,
infer missing products or repair source documents. A rejected source must be
reviewed upstream; the importer never silently fixes it.

Output ordering is stable, no import timestamp is added, and repeated imports
of the same input produce byte-identical JSON. Source order is preserved where
it carries meaning (revision history, product lists, relationships and
vulnerability order).

## Product-tree recursion bound

The importer enforces a maximum of 25 nested `product_tree.branches` levels.
The OASIS CSAF 2.0 Technical Committee FAQ documents this limit even though it
is not formally expressed in the CSAF 2.0 JSON Schema (see the [OASIS CSAF 2.0
FAQ](https://github.com/oasis-tcs/csaf/blob/master/csaf_2.0/guidance/faq.md)).
Documents exceeding the limit are rejected with a path-specific
`CSAFImportError` before deeper recursive traversal can consume unbounded
stack depth. The boundary is tested
at exactly 25 levels and at 26 levels.

## Specification

Implementation target: OASIS Common Security Advisory Framework Version 2.0:
https://docs.oasis-open.org/csaf/csaf/v2.0/os/csaf-v2.0-os.html


## Read-only history inspection

List and verify the complete local revision store:

    python -m scripts.inspect_csaf_store imports/csaf-history

Emit a machine-readable report:

    python -m scripts.inspect_csaf_store imports/csaf-history --format json

The command is read-only. It checks each stored revision's source SHA-256,
identity directory, publisher namespace, tracking version, and derived indexes
by re-importing the retained source document. It also detects conflicting
source documents recorded under the same publisher namespace, advisory ID and
version. A present advisory lock is reported as a warning and is never removed.
Invalid records, symlinks, unexpected files and conflicting versions cause a
non-zero exit status. A missing store is an error; inspection does not create it.

New revisions also carry `revision_store.metadata_integrity_version: 1`
and `revision_store.metadata_sha256`. The digest is a canonical SHA-256 over
all revision-store metadata except the digest field itself. The inspector
validates it before accepting capture or retrieval metadata and reports
`metadata_integrity: PASS`. If the version marker exists but the digest is
missing, inspection fails. Older records created before these fields existed
remain readable and are marked `NOT_PRESENT`; they are not silently rewritten
or retroactively sealed.

This metadata digest detects partial or accidental changes such as replacing a
valid capture timestamp or operator-reported URL while leaving the rest of the
record intact. It is not a signature: an administrator able to rewrite the
record can also recompute the digest. It does not authenticate the publisher or
the operator's retrieval assertion.

The inspector also rejects duplicate JSON object keys in stored revision
records, avoiding ambiguous interpretations of the metadata and its digest.

The report lists revisions by content digest and preserves version labels as
opaque strings. It deliberately does not designate a latest revision or
determine which revision should drive an asset assessment. An active writer lock
and its matching temporary revision file are reported as warnings, not as
corruption. An orphaned temporary file without the matching lock is an error;
empty advisory identity directories are warnings. Verification proves internal
consistency relative to the stored source document, not vendor authenticity; it
cannot detect an administrator who rewrites both the source and all corresponding
hashes and metadata, including the per-revision metadata digest when present.
