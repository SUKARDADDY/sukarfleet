# sukarfleet: project rules

This file owns only what is specific to this repo. `README.md` documents the rest.

## CI

- A new test goes into an existing job. Add a job only if none of them fits.
- Tests wait for a result, never for a fixed time. If a test turns red without a
  mistake, fix the test.
- If your change makes a check more than a minute slower, say so in the pull
  request, with the time before and after.
- Never cut `guard`. It keeps private names and addresses out of this public repo.
