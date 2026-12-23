# modsecurity-openapi

Validates HTTP requests against an OpenAPI 3.0.x or 3.1.x document: route and method matching, path, query, header and cookie parameters, and JSON, form-urlencoded and XML bodies against their schemas.

Compile the document once with `CompiledSpec::from_yaml` or `from_json`. Per request, `match_operation` finds the operation, `validate_parameters` checks the parameters and `validate_body` checks the `Content-Type` and body. `validate_request` runs all of them.

It does not depend on the engine (`modsecurity`) or on the rest of the workspace. It came from OpenShield (https://github.com/meirdev/openshield, `crates/openshield-openapi` at 01d92c1), where it is the validator behind schema validation.

The test fixtures under `src/tests/fixtures` are derived from [libopenapi-validator](https://github.com/pb33f/libopenapi-validator); see `LICENSE-libopenapi-validator.md`.
