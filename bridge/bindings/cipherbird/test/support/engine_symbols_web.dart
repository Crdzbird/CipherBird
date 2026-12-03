/// No dynamic libraries on the web; the tests that call this run on the VM.
List<String> missingSymbols(String path, List<String> names) =>
    throw UnsupportedError('no dynamic libraries on the web');
