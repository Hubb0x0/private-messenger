# SPDX-License-Identifier: AGPL-3.0-only
# Voix anonymisée : whisper.cpp + espeak-ng dans une seule bibliothèque. Appelé par scripts/voix-build.sh.
cmake_minimum_required(VERSION 3.22)
project(pm_voix C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_CXX_VISIBILITY_PRESET hidden)

foreach(v PM_WHISPER PM_ESPEAK PM_ESPEAK_DATA)
  if(NOT ${v})
    message(FATAL_ERROR "${v} manquant (voir scripts/voix-build.sh)")
  endif()
endforeach()

# --- espeak-ng : outil hôte (production des données) ou bibliothèque aux fichiers inclus ---
set(L ${PM_ESPEAK}/src/libespeak-ng)
set(ESPEAK_SRC)
foreach(f common mnemonics error ieee80 compiledata compiledict dictionary encoding intonation langopts numbers
          phoneme phonemelist readclause setlengths spect ssml synthdata synthesize tr_languages
          translate translateword voices wavegen speech espeak_api)
  list(APPEND ESPEAK_SRC ${L}/${f}.c)
endforeach()
foreach(f case categories ctype proplist scripts tostring)
  list(APPEND ESPEAK_SRC ${PM_ESPEAK}/src/ucd-tools/src/${f}.c)
endforeach()
function(espeak_options t)
  target_include_directories(${t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR} ${PM_ESPEAK}/src/include/compat
                             ${PM_ESPEAK}/src/ucd-tools/src/include)
  target_include_directories(${t} PUBLIC ${PM_ESPEAK}/src/include)
  target_compile_definitions(${t} PRIVATE PATH_ESPEAK_DATA="/pm")
  target_compile_definitions(${t} PUBLIC LIBESPEAK_NG_EXPORT=1)
  target_compile_options(${t} PRIVATE -w -fwrapv)
endfunction()

if(PM_DATA_TOOL)
  add_executable(espeak-data ${ESPEAK_SRC} ${L}/soundicon.c ${PM_ESPEAK}/src/espeak-ng.c)
  espeak_options(espeak-data)
  target_link_libraries(espeak-data PRIVATE m)
  return()
endif()

# Noms sans majuscule : espeak-ng met les noms de voix en minuscules.
configure_file(${PM_ESPEAK_DATA}/lang/roa/fr ${CMAKE_CURRENT_BINARY_DIR}/data/lang/fr COPYONLY)
configure_file(${PM_ESPEAK_DATA}/lang/gmw/en-US ${CMAKE_CURRENT_BINARY_DIR}/data/lang/en COPYONLY)
add_library(pm-espeak STATIC ${ESPEAK_SRC} pm_soundicon.c pm_files.c pm_files.S)
espeak_options(pm-espeak)
target_include_directories(pm-espeak PRIVATE ${L})
set_source_files_properties(${ESPEAK_SRC} PROPERTIES COMPILE_OPTIONS "-include;${CMAKE_CURRENT_SOURCE_DIR}/pm_files.h")
set_source_files_properties(pm_files.S PROPERTIES COMPILE_OPTIONS "-I${PM_ESPEAK_DATA};-I${CMAKE_CURRENT_BINARY_DIR}/data")

# --- whisper.cpp : processeur seul, ni chargement de greffon, ni OpenMP, ni accélérateur ---
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(WHISPER_BUILD_SERVER OFF CACHE BOOL "" FORCE)
set(GGML_NATIVE OFF CACHE BOOL "" FORCE)
set(GGML_OPENMP OFF CACHE BOOL "" FORCE)
set(GGML_BACKEND_DL OFF CACHE BOOL "" FORCE)
set(GGML_LLAMAFILE OFF CACHE BOOL "" FORCE)
set(GGML_CPU_KLEIDIAI OFF CACHE BOOL "" FORCE)
set(GGML_CCACHE OFF CACHE BOOL "" FORCE)
add_subdirectory(${PM_WHISPER} whisper EXCLUDE_FROM_ALL)
target_compile_options(ggml-base PRIVATE -include ${CMAKE_CURRENT_SOURCE_DIR}/pm_noexec.h)

add_library(pm-voix-core STATIC pm_voix.cpp)
target_include_directories(pm-voix-core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_options(pm-voix-core PRIVATE -Wall -Wextra -Werror -fstack-protector-strong)
target_link_libraries(pm-voix-core PUBLIC pm-espeak whisper)

if(ANDROID)
  add_library(pm_voix SHARED pm_jni.cpp)
  target_compile_options(pm_voix PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(pm_voix PRIVATE pm-voix-core)
  target_link_options(pm_voix PRIVATE -Wl,--gc-sections -Wl,--exclude-libs,ALL -Wl,-z,max-page-size=16384
                      -Wl,-z,relro -Wl,-z,now -Wl,--build-id=none -s)
else()
  add_executable(pm-voix-test pm_test.cpp)
  target_link_libraries(pm-voix-test PRIVATE pm-voix-core)
  if(PM_FUZZ)
    # Sans la limite « une lecture par processus », pour enchaîner les essais.
    target_compile_definitions(pm-voix-core PRIVATE PM_FUZZ)
    add_executable(pm-voix-fuzz pm_fuzz.cpp)
    target_link_libraries(pm-voix-fuzz PRIVATE pm-voix-core)
    target_link_options(pm-voix-fuzz PRIVATE -fsanitize=fuzzer)
  endif()
endif()
