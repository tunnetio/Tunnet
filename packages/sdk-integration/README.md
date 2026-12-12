# SDK integration tests

End-to-end tests of the published `@tunnet/sdk` (built from [tunnetio/core](https://github.com/tunnetio/core)) against this repository's management API and control plane: API-key enrollment through `sdk-nodes`, key and network scoping, and `TunnetNode.create`.

They need a running `tunnet-control`, the management API and the database. Set `DATABASE_URL` and `TUNNET_TEST_SDK_API_KEY` in the root `.env` (optionally `TUNNET_TEST_MANAGEMENT_URL`, `TUNNET_TEST_CONTROL_URL`, `TUNNET_TEST_ORG_ID`, `TUNNET_TEST_NETWORK_ID`), then run:

```sh
bun run test:sdk
```

The tests skip themselves when the environment or the services are missing. The native suite needs a complete `@tunnet/sdk` release with its platform binary; `TUNNET_TEST_SDK_API_ONLY=1` runs only the API enrollment tests. To test a new SDK release, bump `@tunnet/sdk` in `package.json`.
