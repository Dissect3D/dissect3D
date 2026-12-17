# Documentation page template

Use this outline when a page needs a reproducible procedure. Omit sections
that do not apply. Link to the source that owns each behavior and check
relative links and anchors from a clean checkout.

```markdown
# Task or concept

State the outcome and intended audience.

## Before you begin
List prerequisites, supported hosts and versions, and any data or permissions
needed. Identify the scope of the instructions.

## Steps
Give commands and expected output in order. Use disposable inputs where
appropriate and explain consequential choices.

## Errors and recovery
Describe actionable failures, recovery, and cleanup.

## Ownership and verification
Link to the source owners. Give the verification date, host, configuration,
and any unverified cases; distinguish source inspection from a runtime check.
```

Use domain names consistently while preserving wire strings, database keys and
public identifiers exactly. Explain ownership, errors and the reason for a
constraint. For example, call the durable component the **Store**, but retain
the configuration key `connection.data_root`: the Store owns the data root's
durable metadata, and the key is part of the CLI configuration surface.
