# IPIN mini core sources live three levels up; ESP-IDF component wrapper.
set(IPIN_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../../..)
idf_component_register(
  SRCS "app_main.c"
       "${IPIN_ROOT}/shell/mini/ipin_mini.c"
       "${IPIN_ROOT}/shell/mini/example_esp32.c"
       "${IPIN_ROOT}/core/ipin_core.c"
       "${IPIN_ROOT}/core/ipin_proto.c"
       "${IPIN_ROOT}/core/fe.c"
       "${IPIN_ROOT}/core/ge.c"
       "${IPIN_ROOT}/core/sc.c"
       "${IPIN_ROOT}/core/sha512.c"
       "${IPIN_ROOT}/core/verify.c"
       "${IPIN_ROOT}/core/sign.c"
       "${IPIN_ROOT}/core/keypair.c"
       "${IPIN_ROOT}/core/add_scalar.c"
       "${IPIN_ROOT}/core/key_exchange.c"
  INCLUDE_DIRS "." "${IPIN_ROOT}/shell/mini" "${IPIN_ROOT}/core"
  REQUIRES nvs_flash lwip freertos)
