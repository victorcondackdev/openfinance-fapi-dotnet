module github.com/victorcondackdev/openfinance-fapi-dotnet/tools/vecgen

go 1.22

// The generator runs against a local checkout of the Go implementation,
// cloned next to this repository (../openfinance-fapi-go relative to the repository root).
replace github.com/victorcondackdev/openfinance-fapi-go => ../../../openfinance-fapi-go

require github.com/victorcondackdev/openfinance-fapi-go v0.0.0-00010101000000-000000000000
