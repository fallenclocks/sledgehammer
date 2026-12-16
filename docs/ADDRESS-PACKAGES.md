# Reviewed address packages

Use this offline workflow to compile trusted local releases and verify distributed packages. SHA-256 detects mismatched files. Use the signed verification path below to authenticate a publisher. Signing stays external. No installation, fallback scan or callable wrapper is provided.

## Reproduce the synthetic drill

In PowerShell, set `$env:SLEDGEHAMMER_PATCH_FIXTURES` to a new absolute directory under ignored scratch storage. Run `cargo test -p sledgehammer-discover --test patch_review`, then clear the variable. A, B and C each contain a generated sample.exe, indexed project, selection.json, review.json, private bundle.json, db.json, plan.json, truth.json and package directory. B reuses the setter's address for the getter. C moves a field and deliberately holds the setter. D is a fourth release on the same C build. A new independent review restores the setter while C remains held. Keep the entire drill local.

D contains review.json, bundle.json, plan.json and package/{manifest.json,table.shrt}. Reuse C/project, C/sample.exe and C/selection.json. Supply C/db.json for both --db and --parent-db and C/package for --parent. D pins the C manifest, retains the getter record and explicitly replaces the quarantined setter record from B with the reviewed active record in C. The unchanged executable triggers no database migration or automatic restoration. Compare D with C using --compare-parent C/package to see the restored dependency.

From A, with the developer executable on PATH, run

```text
sledgehammer-discover compile-package --project project --exe sample.exe --selection selection.json --review review.json --db db.json --plan plan.json --out another-package
sledgehammer-discover check-package --package another-package --exe sample.exe --requirements client.json
```

For B append `--parent ../A/package --parent-db ../A/db.json` to compilation. For C use B. Supply `--names` if the review needs a name book. Output must be a new directory. Keep older releases for their exact builds.

## Private plan

The following abbreviated single-symbol example shows the complete set of plan fields. Replace digest placeholders with lowercase SHA-256 over exact file bytes.

```json
{
  "schema": 1, "library": "demo.health", "release": 1,
  "parent_sha256": null, "database_sha256": "<db.json>", "review_sha256": "<review.json>",
  "symbols": [
    {"key":"health.get","id":90,"kind":"function","domain":"health",
     "contract_revision":1,"status":"available","record":1}
  ]
}
```

Each library maintains its own history. The first database must reproduce a fresh harvest. Subsequent releases increment by one, pin the previous manifest bytes in parent_sha256 and supply its exact database. For a changed build the compiler reruns the standard migration. If match-builds used --old-exe, also pass --parent-exe with that exact previous executable. The compiler verifies its digest before replaying the old-image migration. For the same build it expects the previous database unchanged. A freshly numbered harvest cannot substitute for a migration.

Use the selection ID as key. Assign a positive permanent u64 number separately. Function and vtable bindings require the unique active record number at the reviewed location. If migration quarantines the previous record, an independently approved replacement must also set `replaces_record` to the old internal number. The previous release commitment and quarantine must both match. For field_offset omit record and add a public owner identifier and width in bytes, e.g. `"owner":"Health","width":4`. Both must agree with reviewed field evidence. Never use private names or decorated descriptors in public identifiers. Data needs no record or field metadata.

Each review selects 1 to 256 candidates. Every selected key and every prior key needs an explicit disposition. Available entries require a valid approval. Mark a disputed binding held and omit record to withhold it even if approved. Reopening requires a fresh successful review against the build. Retired keys and numbers stay reserved forever. Keep the kind, domain, owner and width stable. Increment contract_revision for changed reviewed semantics. Use a new key and number for a different identity.

## Reopen a held binding

For a transition from held to available, include `"reopens_parent_sha256":"<digest>"` on that ID’s private approval in the schema 1 review. Use the 64 lowercase hexadecimal SHA-256 characters of the exact immediate parent manifest bytes. In the synthetic drill only the D decision for health.set names the C manifest. Omit the field completely for every other approval, including the first release, continued holds and already available bindings. Explicit null is invalid.

The exporter checks the digest format. The package compiler checks the transition and digest for both individual and batched reviews. Repinning the plan to an old approval cannot reopen a hold. The acknowledgement records the intended parent but does not prove review time or reviewer identity. It remains private and does not enter the public contract hash or table.

## Combine independent reviews

For a larger library use `compile-package --review-set index.json` in place of both `--selection` and `--review`. Keep the same project, executable, plan, database, optional names and parent arguments. Set the private plan's `review_sha256` to the lowercase SHA-256 of the exact index bytes. Pin each member's exact file bytes separately.

~~~json
{
  "schema": "sledgehammer.review-set/1",
  "batches": [
    {"selection":"fields.json","selection_sha256":"<digest>","review":"fields-review.json","review_sha256":"<digest>"},
    {"selection":"methods.json","selection_sha256":"<digest>","review":"methods-review.json","review_sha256":"<digest>"}
  ]
}
~~~

The index accepts 2–64 batches with 1–256 selections each. Use distinct adjacent regular files. Filenames must begin with an ASCII letter or digit, use only ASCII alphanumeric characters, dots, underscores or hyphens, and be at most 128 characters with no trailing dot. Directory components, symbolic links and Windows reparse points are refused. Limits are 256 KiB for the index, 16 MiB per member and 64 MiB across all members.

Every batch goes through the ordinary review exporter with the same build and project revision. Supply a decision for every selected ID. Selected IDs must be disjoint even when rejected. Where prior metadata repeats, it must agree. A rejected binding can only be explicitly held or retired. The public plan, identity history and migration rules remain the same. Changing batch order requires repinning the index and leaves public output unchanged. The private index and decisions stay local.

Pass `--review-set INDEX` to the Fable-EXT review adapter. For each batch, run `export-review` on its exact selection and review files using the same project and executable. Save the private JSON output alongside that selection as `<selection filename>.bundle.json`, retaining the original extension. For example, `fields.json` needs `fields.json.bundle.json`. Keep these bundles out of the public package.

## Player files and clients

Only manifest.json and table.shrt belong to the package. The strict sledgehammer.address-package/1 manifest records library, release, parent_sha256, database_sha256, build (exact executable SHA-256), target (x86_64-pc-windows-msvc), payload_sha256 and symbols ordered by public ID. Each symbol carries key, id, kind, domain, contract_revision, status (available, held or retired), owner and width (null outside fields), and nullable record_sha256 and contract_sha256 commitments retained through holds. The stripped table uses artifact-local slots. Never pass a public ID directly to the raw table reader.

Enable the `address-package` feature of sledgehammer-scan. Use `package::Package::open` with trusted library identity and independently measured module digest. Then use `check` and `lookup` on that instance. Locations are RVAs or owner-relative offsets. A domain identifies a capability group. Declare each feature's dependencies explicitly. Only features requiring an unavailable or incompatible dependency are disabled.

Example client.json

```json
{"library":"demo.health","features":[
  {"name":"read","dependencies":[
    {"key":"health.get","kind":"function","domain":"health","contract_revision":1},
    {"id":75,"kind":"field_offset","domain":"stats","contract_revision":1,"optional":true}
  ]},
  {"name":"write","dependencies":[
    {"id":91,"kind":"function","domain":"health","contract_revision":1}
  ]}
]}
```

Specify exactly one key or id. A dependency may also carry `contract_sha256`, a lowercase SHA-256 that pins the exact reviewed contract. A framework copies it from the symbol in the manifest of the release it was built against. A symbol whose contract_sha256 differs or is null then fails with wrong_contract, even at the same contract_revision. Omit it to match on contract_revision alone. The JSON report lists each feature and dependency in request order. Exit 0 means all required dependencies match, 2 means a required input failed, and 1 means invalid input or package. A missing optional dependency is reported and leaves its feature enabled.

## Validate an immediate parent

With the address-package feature, call `current.open_parent(previous_manifest_bytes, previous_table_bytes)?` on the validated current Package. This returns the previous Package. Use the exact original bytes because reformatting the parent manifest changes its SHA-256. Authenticate the current release independently before relying on the link. This check covers a single generation and the previous declared build. It does not measure a previous executable or verify a second signature.

Both manifests must list symbols in strictly increasing numeric ID order. The compiler sorts plan inputs and joins review decisions to candidates by public key. The reader rejects unordered manifests. The previous release must be consecutive and from the same library. Each existing number retains its key, kind, domain, owner and width. Contract revisions cannot decrease. Changing an existing contract hash requires a revision increase on an available symbol. A previously unbound hold may receive its first commitment on approval. Held and retired entries preserve earlier contract revisions, contract hashes and record commitments. Retired identities cannot return.

The database record can change while the reviewed contract stays the same. The compiler checks `replaces_record` against the previous commitment and the quarantined record in the private database. The public reader cannot replay that migration.

### Reproduce a contract commitment

For each approved available symbol, construct the four-element JSON array `[kind,owner,scalar,reviewed]`. Use the exported candidate kind, owner and scalar and the matching approval's normalized reviewed contract. Represent absent elements as JSON null. Only fields carry owner and scalar. Only functions carry a reviewed contract. Preserve array order, recursively sort object keys ascending by UTF-8 bytes and serialize as compact UTF-8 JSON with no BOM, whitespace between tokens or trailing newline. Use serde_json string escaping, keeping non-ASCII characters as UTF-8. Do not include the key, address, revision, numeric ID, review notes or other inputs. The lowercase hexadecimal SHA-256 of those bytes is contract_sha256.

The synthetic field preimage `["field_offset","Health","u32",null]` yields `099913ef5dc7e297e5ba258ae6dbd1c364acb9ea57eca3d0452b6c6c85f32b9a`. An independent client can compare the commitment against its own reviewed semantics. The public manifest alone cannot recover a private function contract.

## Verify an externally signed release

Have your existing signing service sign the exact bytes of manifest.json with standard Ed25519. Preserve whitespace, encoding and line endings. Request the raw 64-byte detached signature as manifest.sig. The manifest binds table.shrt through payload_sha256. Keep signing keys in the service. The client must obtain the trusted 32-byte publisher public key through an independent authenticated channel. A key supplied by a package cannot establish trust.

For a direct upgrade, run the following with the pinned public key encoded as 64 lowercase hex characters, your own client requirements and a locally measured executable. Replace the placeholders with independent values.

~~~text
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json --publisher-key KEY_HEX --signature manifest.sig --minimum-release 2 --expected-parent PRIOR_MANIFEST_SHA256
~~~

The public key and signature are required together. Both upgrade controls are optional and require signed mode. The minimum is inclusive and positive. The expected parent is the lowercase SHA-256 of the previously authenticated manifest bytes and permits only its direct successor. Omit that option on first use. The caller stores its own trusted revision floor and previous digest. This tool maintains no global trust store or rollback state. Omitting all four options explicitly reports unsigned mode, appropriate only for trusted local fixtures or independently authenticated inputs.

Rust consumers enable package-signing and call Package::open_verified(manifest, payload, library, build, &policy, signature). PublisherPolicy carries public_key, minimum_release and expected_parent. The verifier uses Ed25519 strict verification, then validates the complete package and checks the upgrade constraints. Any failure produces no package. Never retry an authentication failure in unsigned mode.

For an externally authenticated Fable-EXT import, consume the JSON directly from a successful trusted verifier invocation. Require trust.mode equal to verified, match trust.library, trust.build, trust.release and trust.publisher_key_sha256 against your policy and pin trust.manifest_sha256. The publisher fingerprint hashes the raw public key. Rehash the actual manifest and table at import and compare both pins, including trust.payload_sha256. The report includes trust.parent_sha256. A copied JSON report alone cannot prove authenticity. Exit 2 can carry a verified identity while reporting missing required dependencies. Treat those features as unavailable.

## Numeric fixture client

Build once with the command below. Use the preceding requirements example with key health.get replaced by id 90. Pass the independently computed lowercase module digest for each generated executable.

~~~text
cargo build -p sledgehammer-scan --example numeric_client --features address-package
target/debug/examples/numeric_client.exe A/package demo.health BUILD_SHA256 numeric.json
~~~

The example accepts numeric selectors only. It reports unsigned local results and emits locations only for enabled features with matching dependencies. On C the held setter yields no location, while the field offset changes from 32 to 40.

## Compare a release in the offline Review tab

Append `--compare-parent DIR` to check-package. For example, from C in the synthetic drill, save the JSON output locally.

~~~text
sledgehammer-discover check-package --package package --exe sample.exe --requirements client.json --compare-parent ../B/package > impact.json
~~~

Use a UTF-8 output file. Exit 2 still produces the comparison when required dependencies fail. The current package must match the measured executable. Its parent digest must match the previous manifest bytes exactly. The compiler's library, consecutive release and identity constraints apply. The parent payload is checked against the previous manifest and its declared build. Only the current executable is measured. In signed mode the authenticated current manifest pins the parent. An invalid parent aborts the comparison.

The impact object uses schema sledgehammer.package-impact/1. Each requested dependency gets a row, including optional and missing requests. Repeated requests count separately. IDs are decimal strings to preserve all 64 bits. Rows include feature state, expected and actual contracts with their contract_sha256 (null when absent), availability, reason, and change. Address reuse means a different public identity occupied the current RVA in the prior release. Field offsets never trigger address reuse. No locations, private evidence or reviewer notes are exported in the comparison.

Totals count required requests and the compatible subset (available), optional requests and their compatible subset (optional_available), plus held and missing requests across both groups. Unscored counts all requests because comparing packages does not independently establish correctness. Keep feature names public if sharing summaries. Compatibility and correctness are separate measures.

In the offline report for the current build open Review and choose Load compatibility report. Select the complete JSON file, up to 4 MiB and 5,000 rows. Search by feature, key or numeric ID, filter unmet prerequisites or changes and page through 50 rows at a time. Find review evidence searches the existing local review catalog by key when present. This is an in-memory advisory view. The viewer does not authenticate a JSON report, alter approvals or enable runtime features.
