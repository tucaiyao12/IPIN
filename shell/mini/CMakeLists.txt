# ESP-IDF component for the generic IPIN mini core (ESP32 = one target).
# Copy shell/mini + core into components/ipin_mini/ keeping relative layout,
# or set IPIN_CORE_DIR. UNVERIFIED: no esp-idf/hardware in this environment.
set(IPIN_CORE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../core")
idf_component_register(
  SRCS "ipin_mini.c" "example_esp32.c"
       "${IPIN_CORE_DIR}/ipin_core.c" "${IPIN_CORE_DIR}/ipin_proto.c"
       "${IPIN_CORE_DIR}/ipin_cap.c"
       "${IPIN_CORE_DIR}/fe.c" "${IPIN_CORE_DIR}/ge.c" "${IPIN_CORE_DIR}/sc.c"
       "${IPIN_CORE_DIR}/sha512.c" "${IPIN_CORE_DIR}/verify.c"
       "${IPIN_CORE_DIR}/sign.c" "${IPIN_CORE_DIR}/keypair.c"
       "${IPIN_CORE_DIR}/add_scalar.c" "${IPIN_CORE_DIR}/key_exchange.c"
  INCLUDE_DIRS "." "${IPIN_CORE_DIR}"
  REQUIRES nvs_flash lwip esp_hw_support)
