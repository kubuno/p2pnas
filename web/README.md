# Kubuno p2pnas - web

The web frontend of the p2pnas module (React, `@kubuno/sdk` and `@ui`), loaded at runtime by the Kubuno host, which calls the `register()` function exported by `src/entry.ts`.

It provides:

- the **My Cloud** mount for Drive (`src/myCloudSource.ts`), which exposes the user's peer-to-peer storage as a Drive source;
- the **administration panel** (`src/admin/`) for the module's administrators.

```bash
npm ci
npm run build    # -> dist/{entry.js, entry.css}
```

The project is also listed in `Kubuno.P2pnas.slnx` (`Kubuno.P2pnas.Web.esproj`) for Visual Studio.
