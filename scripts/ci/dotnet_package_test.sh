#!/usr/bin/env bash
# Packs the CipherBird NuGet package from whatever engines are staged under
# bridge/bindings/cipherbird-dotnet/CipherBird/runtimes/, installs it into a
# new console app from a local feed, and runs that app with no
# CIPHERBIRD_LIBRARY, so the engine is found the way a NuGet consumer finds
# it. Fails if the package lacks an engine for this machine.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(cat "$ROOT/VERSION")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
if command -v cygpath > /dev/null 2>&1; then
    WORK="$(cygpath -m "$WORK")"
    ROOT="$(cygpath -m "$ROOT")"
fi
unset CIPHERBIRD_LIBRARY
dotnet pack "$ROOT/bridge/bindings/cipherbird-dotnet/CipherBird" -c Release -o "$WORK/feed" --nologo -v q
unzip -l "$WORK/feed/CipherBird.$VERSION.nupkg" | awk '/runtimes\//{print "packed    " $4}'
mkdir "$WORK/app"
cat > "$WORK/app/app.csproj" <<XML
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net8.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <RestorePackagesPath>$WORK/packages</RestorePackagesPath>
  </PropertyGroup>
  <ItemGroup>
    <PackageReference Include="CipherBird" Version="$VERSION" />
  </ItemGroup>
</Project>
XML
cat > "$WORK/app/Program.cs" <<'CS'
using CipherBirdNet;
CipherBird.Init();
string digest = Convert.ToHexString(CipherBird.Sha256("abc"u8.ToArray())).ToLowerInvariant();
const string Want = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
Console.WriteLine($"engine {CipherBird.Version()}, sha256(abc) {digest}");
return digest == Want ? 0 : 1;
CS
cat > "$WORK/app/nuget.config" <<XML
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$WORK/feed" />
    <add key="nuget" value="https://api.nuget.org/v3/index.json" />
  </packageSources>
</configuration>
XML
dotnet run --project "$WORK/app" -v q
echo "the packaged engine loads from the NuGet package"
