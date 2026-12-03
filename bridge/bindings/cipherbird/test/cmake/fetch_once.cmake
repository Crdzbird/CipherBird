# One call of cipherbird_fetch_engine, as the plugin's build makes it; run by
# engine_resolver_test.cmake in a child process so a refusal can be observed.
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/cipherbird_engine.cmake")
cipherbird_fetch_engine("${BASE_URL}" "${PINS}" "${ASSET}" "${DEST}")
