# Public API

What SharpSCTP exposes is written down, and the package's version says what changed in it since the
last release, as [semantic versioning](https://semver.org) has it. Three checks do this:

- **The API files.** `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt` next to the project list
  its public types and members, the same on all four target frameworks. Shipped is the API as
  released; Unshipped is what changed since. A public symbol missing from them is a warning, RS0016,
  until it is listed. A listed one that is gone fails the build with RS0017.
- **Package validation.** The package is checked for its target frameworks agreeing with one another:
  what netstandard2.0 offers, net472, net10.0 and net11.0 have to offer too. Once there is a release,
  the package is compared with it as well, and a binary or source breaking change fails the build
  with a CP error.
- **The version.** Before the package is made, the version is checked against the last release
  (`PackageValidationBaselineVersion`) and what `PublicAPI.Unshipped.txt` holds. A version too low
  for the change fails the build with APIVER002, naming the lowest version that would do.

All three run on every `dotnet build` of the library, because the build packs. `dotnet pack` on its
own does not rebuild, and validates whatever binaries are already in `bin`.

## What version a change needs

| Since the last release | From 1.0 | Before 1.0 |
|---|---|---|
| Something removed or changed: a `*REMOVED*` line in Unshipped, or a `CompatibilitySuppressions.xml` | major: 1.4.2 → 2.0.0 | minor: 0.4.2 → 0.5.0 |
| Something added: any other line in Unshipped | minor: 1.4.2 → 1.5.0 | patch: 0.4.2 → 0.4.3 |
| The API unchanged | patch: 1.4.2 → 1.4.3 | patch: 0.4.2 → 0.4.3 |

A prerelease counts as its version: 2.0.0-preview.1 is enough for a breaking change after 1.4.2.

The version is `Version` in `src/Directory.Build.props`. The assembly version follows from it and
changes only on a breaking release: 1.4.2 is assembly 1.0.0.0 and 2.0.0 is 2.0.0.0. Before 1.0,
0.4.2 is 0.4.0.0. So code built against one release binds to any later one that breaks nothing.

## Adding to the API

List what the RS0016 warnings name. Accept their fix in the IDE ("Add to public API"), or run it from
the command line:

```
dotnet format analyzers src/SharpSCTP/SharpSCTP.csproj --diagnostics RS0016 --severity warn
```

The new lines land in `PublicAPI.Unshipped.txt`, and the next release needs a new minor version.

A member that only some frameworks have, inside an `#if`, is better kept internal, so that the API
stays the same on all four.

Adding a member to an interface or an abstract class breaks whoever implements it. Package validation
reports it once there is a release; the next version then has to be a major one.

## Removing or changing the API

RS0017 names what disappeared. To record the removal, move its line from Shipped to Unshipped with a
`*REMOVED*` prefix. A member whose signature changed is the removal of the old line and the addition
of the new one.

If package validation then reports a CP error, the change breaks code built against another framework
or against the last release. When that is intended, record it:

```
dotnet build src/SharpSCTP/SharpSCTP.csproj -c Release -p:ApiCompatGenerateSuppressionFile=true
```

That writes `CompatibilitySuppressions.xml` next to the project, and the version check counts it as a
breaking change. Say in the pull request what broke.

## Releasing

1. Set `Version` in `src/Directory.Build.props`: the build says what it has to be at least.
2. Ship the API: move Unshipped into Shipped, dropping each `*REMOVED*` line along with the shipped
   line it removes:
   ```
   dotnet msbuild src/SharpSCTP/SharpSCTP.csproj -t:ShipPublicApi
   ```
3. Build, and publish the package from `nugets/`.
4. Once it is on nuget.org, set `PackageValidationBaselineVersion` in `src/SharpSCTP/SharpSCTP.csproj`
   to it, and delete any `CompatibilitySuppressions.xml`: the next release is compared with this one.

Until the first release the baseline is unset. Then only the API files and the agreement of the
target frameworks are checked, and any version will do.
