# Sift

AI spam filtering for iCloud Mail, running on your own hardware.

- `project.yml` is the XcodeGen spec and holds the version. Run `make project` after editing it.
- Pushing a change in `site/` to main publishes the website.

<important if="you are changing the server's API">

- `docs/api-contract.md` is the contract with the Mac app. Installed apps update themselves first, then offer to update the server, so new apps have to work with older servers.
</important>
