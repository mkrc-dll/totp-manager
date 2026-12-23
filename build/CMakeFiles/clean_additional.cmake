# Additional clean files
cmake_minimum_required(VERSION 3.16)

if("${CONFIG}" STREQUAL "" OR "${CONFIG}" STREQUAL "Release")
  file(REMOVE_RECURSE
  "CMakeFiles/totp-manager_autogen.dir/AutogenUsed.txt"
  "CMakeFiles/totp-manager_autogen.dir/ParseCache.txt"
  "totp-manager_autogen"
  )
endif()
