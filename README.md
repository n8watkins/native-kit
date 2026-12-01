# native-kit

Shared native building blocks for the n8builds desktop apps (Scribe and Traybay).

A piece moves into this repo only when a second app needs it in the same form.
Today that is one crate:

| Crate | What it does |
|---|---|
| `n8-update` | A self-updater that reads Tauri's update feed (`latest.json`), downloads the update, checks its minisign signature and starts the NSIS setup with the same arguments `tauri-plugin-updater` uses. |

## License

MIT, see [LICENSE](LICENSE).
