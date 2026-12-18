### New features

- The Gafaelfawr client now supports Safir 17 as well as Safir 16.

### Other changes

- Update to Safir 17 and version 3 of the Sentry SDK. Sentry now receives traces as streamed spans instead of transactions, and some span operations have new names (for example, Redis spans are now `db.query` and middleware spans are now `middleware`), so any Sentry dashboards or alerts that use the old names must be updated. Sentry events no longer include request bodies, cookies, or the values of local variables in stack traces. Self-hosted Sentry servers must be version 26.4.2 or later.
