## Transaction tests are user utilities

The user edits Go and Rust test cases directly to build, inspect and sign real transaction data. Keep inputs easy to change in the test files, with units and examples. Include time and expiration where applicable. Preserve useful output and let external signing reproduce the same digest. Keep fixed regression vectors independent of editable cases. Tests should stay offline and never broadcast automatically.
