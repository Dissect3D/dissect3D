# Support discovery fixtures

These JSON files are exact copies of the sd-1.1 controlled discovery fixtures
reviewed on 2026-11-07. They retain the original declaration, identity, schema,
and literal-vector expectations. They describe test support only.

The public copies were added in commit `3b9df195910b403d99b0953f34040b1a0e5220f2`.
They use LF checkout bytes. The [index](index.json) records the declaration
digests and has SHA-256 `13dfb7cce4f7086f0f73bd08908abd510c9f7823881b7c6fe7acfda930408d7e`.
The [literal vectors](vectors.json) have SHA-256 `add2cd4960fc1529bc6695b669bce80decb94b5fba88751d26188704dffb7e36`.
Changes to expected behavior require contract review. Keep literal
expectations independent of production code.
