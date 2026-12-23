/* SPDX-License-Identifier: MPL-2.0
 * Copyright (C) 2026 HunterEwok
 *
 * The library mldsa-native as one unit that holds every parameter set of ML-DSA, in the way its
 * configuration file describes (mldsa_native_config.h): the code that is the same for all of them
 * comes with the first one alone.
 */

/* Names of functions: cpb_mldsa, the parameter set, an underscore and the name in the library. */
#define MLD_CONFIG_NAMESPACE_PREFIX cpb_mldsa
/* Everything but the interface stays inside this unit. */
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
/* Only keypair_internal, signature_internal and verify_internal of each parameter set: the caller
 * gives the seed, the random bytes and the message representative. */
#define MLD_CONFIG_CORE_API_ONLY
#define MLD_CONFIG_NO_RANDOMIZED_API
/* Less memory for more time. */
#define MLD_CONFIG_REDUCE_RAM

#define MLD_CONFIG_MULTILEVEL_BUILD
#define MLD_CONFIG_MONOBUILD_KEEP_SHARED_HEADERS

#define MLD_CONFIG_MULTILEVEL_WITH_SHARED
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_CONFIG_MULTILEVEL_WITH_SHARED

#define MLD_CONFIG_MULTILEVEL_NO_SHARED
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.c"
#undef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.c"
