# Contributing

Issues and pull requests are welcome in English and Russian.

1. For anything bigger than a small fix, open an issue first.
2. Run the tests: `dotnet test VibeAmbulance.sln -c Release`. A bug fix comes with a test that failed before it.
3. Every action that changes the computer must go through `Confirm.Ask` and list what will change.
4. Report *fixed* only after reading the real state again.
5. Never show, log or save the value of a found key. Report only its place and kind.
6. Tests must not touch the real system. Use temporary folders and the `HKCU\Software\VibeAmbulanceTests` key.
7. Texts in the app are plain and short: what was found, why it matters, what to do. In the code they are Russian inside `T("…")` (`{core:T '…'}` in XAML); the English text goes to [`en.json`](src/VibeAmbulance/Assets/en.json) under the same Russian key. A test fails when one of the two is missing.

Before you attach a screenshot or a log, remove your user name, paths and computer name.
