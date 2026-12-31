# Writes FILE's bytes as a C array, so the example config is built into the program.
function(sniffit_embed_text input symbol output)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${input}")
    file(READ "${input}" hex HEX)
    string(REGEX REPLACE "([0-9a-f][0-9a-f])" "0x\\1," bytes "${hex}")
    file(WRITE "${output}.in" "static const unsigned char ${symbol}[] = {${bytes}0x00};\n")
    configure_file("${output}.in" "${output}" COPYONLY)
endfunction()
