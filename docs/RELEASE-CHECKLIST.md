# Release checklist

- [ ] Confirm ownership or redistribution rights for all source, branding, images, and copy.
- [ ] Run `node scripts/check-syntax.js`.
- [ ] Install each changed service with its lockfile and run its smoke test.
- [ ] Run a dependency audit with the package manager matching each lockfile.
- [ ] Scan the staged release with a secret scanner such as Gitleaks.
- [ ] Confirm `.env`, runtime databases, logs, and `pow/` are absent from the staged tree.
- [ ] Review the diff for production URLs, contacts, analytics IDs, and advertising placements.
- [ ] Initialize the Git repository and inspect the first commit before publishing.
