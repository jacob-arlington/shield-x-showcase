# Upstream WordPress Docker Source

This directory vendors the official docker-library WordPress PHP 8.3 Apache source exactly as used for the SHIELD-X local development image.

- Repository: `docker-library/wordpress`
- Commit: `862322ddbba563563ae63e1dcee31d477626eb8e`
- Source path: `latest/php8.3/apache`
- Source URL: https://github.com/docker-library/wordpress/tree/862322ddbba563563ae63e1dcee31d477626eb8e/latest/php8.3/apache

Vendored files:

- `Dockerfile`
- `docker-entrypoint.sh`
- `wp-config-docker.php`

Do not hand-edit the vendored upstream files. If they need to be refreshed, run:

```powershell
.\scripts\refresh-upstream.ps1
```

Then review the diff before rebuilding the development image.
