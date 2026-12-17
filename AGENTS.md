## Transaction tests are user utilities

The user edits Go and Rust test cases directly to build, inspect and sign real transaction data. Keep inputs easy to change in the test files, with units and examples. Include time and expiration where applicable. Preserve useful output and let external signing reproduce the same digest. Keep fixed regression vectors independent of editable cases. Tests should stay offline and never broadcast automatically.

Use one table-driven transaction test per chain in each language. Make it easy to append a named row with its own Call and network parameters. Keep each row self-contained, even when sample values repeat. Define the sender or signer, recipient or spender, source, token, amount, fees, nonce, block and timing inputs separately for each applicable case, including external signing. Share parsing and verification logic only where it leaves the inputs independent.
