/**
 *
 * @file
 *
 * @copyright Copyright (c) 2023 Nordic Semiconductor ASA
 *
 * SPDX-License-Identifier: LicenseRef-Nordic-5-Clause
 */

#include <psa/crypto.h>
#include <psa/crypto_values.h>
#include <cracen/common.h>
#include "cracen_psa_ctr_drbg.h"
#include "cracen_psa_primitives.h"
#include <sxsymcrypt/blkcipher.h>
#include <cracen/statuscodes.h>
#include <cracen/hardware.h>
#include <sxsymcrypt/trng.h>
#include <sxsymcrypt/aes.h>
#include <sxsymcrypt/keyref.h>
#include <zephyr/kernel.h>
#include <nrf_security_mutexes.h>
#include <nrf_security_mem_helpers.h>
#include <string.h>

#ifdef CONFIG_CRACEN_HW_VERSION_LITE
#define MAX_BITS_PER_REQUEST (1 << 16) /* Cracen Lite only supports 2^16 ctr size */
/* Cracen Lite only supports 2^16 ctr size so will need to reseed before it overflows */
#define RESEED_INTERVAL ((uint64_t)1 << 16)
#else
#define MAX_BITS_PER_REQUEST (1 << 19) /* NIST.SP.800-90Ar1:Table 3 */
#define RESEED_INTERVAL ((uint64_t)1 << 48) /* 2^48 as per NIST spec */
#endif

/** @brief Magic number to signal that PRNG context is initialized */
#define CRACEN_PRNG_INITIALIZED (0xA5B4A5B4)

/* IAR Doesn't support aligned stack variables */
#define ALIGN_UP(value, alignment) \
  (((value) + (alignment) - 1) & ~((alignment) - 1))

#ifdef __IAR_SYSTEMS_ICC__
#define ALIGN_ON_STACK(type, var, size, alignment)                    \
  type var##base[(size) + ((alignment)/sizeof(type))]; \
  type * var = (type *)ALIGN_UP((intptr_t)var##base, alignment)
#else
#define ALIGN_ON_STACK(type, var, size, alignment)                    \
  type var[size] __attribute__((aligned(alignment)));
#endif

#define CRACEN_ENTROPY_AND_NONCE_SIZE (CRACEN_PRNG_ENTROPY_SIZE + CRACEN_PRNG_NONCE_SIZE)

/*
 * CRACEN writes to these stack buffers via DMA. On targets with a data cache the
 * buffers must be cache-line aligned so that the cache maintenance performed
 * around the DMA transfer does not corrupt adjacent stack data. On targets
 * without a data cache CONFIG_DCACHE_LINE_SIZE is not defined (or is 0) and no
 * cache-line alignment is required, so fall back to word alignment.
 */
#if defined(CONFIG_DCACHE_LINE_SIZE) && (CONFIG_DCACHE_LINE_SIZE > 0)
#define CRACEN_STACK_BUF_ALIGN CONFIG_DCACHE_LINE_SIZE
#else
#define CRACEN_STACK_BUF_ALIGN sizeof(uint32_t)
#endif

/*
 * This driver uses a global context and discards the context passed from the user. We do that
 * because we are not aware of a requirement for multiple PRNG contexts from the users of the
 * driver. PRNG initialization is slow and consumes a lot of power, even though we don't have clear
 * numbers on the speed and power consumption at the moment our educated guess is that these issues
 * will cause trouble in the future and so we simplify the driver here.
 */
static cracen_prng_context_t prng;

/* This mutex protects access to the TRNG and to the PRNG context as well. */
NRF_SECURITY_MUTEX_DEFINE(cracen_prng_trng_mutex);

/*
 * @brief Internal function to enable TRNG and get entropy for initial seed and
 * reseed
 *
 * @return 0 on success, nonzero on failure.
 */
static int trng_get_entropy(uint8_t *dst, size_t num_trng_bytes)
{
	int sx_err = SX_ERR_RESET_NEEDED;
	struct sx_trng trng;
	size_t trng_chunk_size;
	bool loop_continue;

	while (num_trng_bytes) {
		/* The sx_trng_get function suggests to return <= 32 bytes at a time */
		trng_chunk_size = MIN(num_trng_bytes, 32);

		loop_continue = true;
		while (loop_continue) {
			switch (sx_err) {
			case SX_ERR_RESET_NEEDED:
				sx_err = sx_trng_open(&trng, NULL);
				if (sx_err != SX_OK) {
					return sx_err;
				}
			/* fallthrough */
			case SX_ERR_HW_PROCESSING:
				/* Generate random numbers */
				sx_err = sx_trng_get(&trng, dst, trng_chunk_size);
				if (sx_err == SX_ERR_RESET_NEEDED) {
					(void)sx_trng_close(&trng);
				}
				break;
			default:
				/* Exit the loop, either there is SX_OK or an error that cannot get
				 * hanlded here.
				 */
				loop_continue = false;
				break;
			}
		}

		num_trng_bytes -= trng_chunk_size;
		dst += trng_chunk_size;

		if (num_trng_bytes && sx_err == SX_OK) {
			sx_err = SX_ERR_HW_PROCESSING;
		} else {
			(void)sx_trng_close(&trng);
			return sx_err;
		}
	}

	return SX_OK;
}

/** @brief Number of DRBG output blocks per CRACEN job in cracen_get_random(). */
#define CTR_DRBG_BATCH_BLOCKS 8
#define CTR_DRBG_BATCH_SZ     (CTR_DRBG_BATCH_BLOCKS * SX_BLKCIPHER_AES_BLK_SZ)

/**
 * @brief Encrypt V+1 to V+num_blocks into out with one CRACEN job, advancing V.
 *
 * CRACEN must be reserved by the caller.
 */
static int ctr_drbg_blocks(uint8_t *out, size_t num_blocks)
{
	int sx_status;

	for (size_t i = 0; i < num_blocks; i++) {
		cracen_be_add(prng.V, SX_BLKCIPHER_AES_BLK_SZ, 1);
		memcpy(&out[i * SX_BLKCIPHER_AES_BLK_SZ], prng.V, SX_BLKCIPHER_AES_BLK_SZ);
	}

	/* In place: each block is fetched before its result is pushed */
	sx_status = sx_blkcipher_ecb_simple(prng.key, sizeof(prng.key), out,
					    num_blocks * SX_BLKCIPHER_AES_BLK_SZ, out,
					    num_blocks * SX_BLKCIPHER_AES_BLK_SZ);
	if (sx_status == SX_OK) {
		prng.reseed_counter += num_blocks;
	}

	return sx_status;
}

/**
 *  Implementation of the CTR_DRBG_Update process as described in NIST.SP.800-90Ar1
 *  with ctr_len equal to blocklen. CRACEN must be reserved by the caller.
 */
static psa_status_t ctr_drbg_update_reserved(uint8_t *data)
{
	int sx_status;

	ALIGN_ON_STACK(uint8_t, temp, CRACEN_ENTROPY_AND_NONCE_SIZE, CRACEN_STACK_BUF_ALIGN);

	_Static_assert(CRACEN_ENTROPY_AND_NONCE_SIZE % SX_BLKCIPHER_AES_BLK_SZ == 0, "");

	sx_status = ctr_drbg_blocks(temp, CRACEN_ENTROPY_AND_NONCE_SIZE / SX_BLKCIPHER_AES_BLK_SZ);
	if (sx_status != SX_OK) {
		safe_memzero(temp, CRACEN_ENTROPY_AND_NONCE_SIZE);
		return silex_statuscodes_to_psa(sx_status);
	}

	if (data) {
		cracen_xorbytes(temp, data, CRACEN_ENTROPY_AND_NONCE_SIZE);
	}

	memcpy(prng.key, temp, sizeof(prng.key));
	memcpy(prng.V, temp + sizeof(prng.key), sizeof(prng.V));
	safe_memzero(temp, CRACEN_ENTROPY_AND_NONCE_SIZE);

	return PSA_SUCCESS;
}

static psa_status_t ctr_drbg_update(uint8_t *data)
{
	psa_status_t status;
	int sx_status = sx_hw_reserve(NULL, SX_HW_RESERVE_DEFAULT);

	if (sx_status != SX_OK) {
		return silex_statuscodes_to_psa(sx_status);
	}

	status = ctr_drbg_update_reserved(data);
	sx_hw_release(NULL);

	return status;
}

/* Instantiation of CTR_DRBG without derivation function. */
psa_status_t cracen_init_random(cracen_prng_context_t *context)
{
	(void)context;

	int sx_err = SX_ERR_CORRUPTION_DETECTED;

	uint8_t entropy[CRACEN_PRNG_ENTROPY_SIZE +
		     CRACEN_PRNG_NONCE_SIZE]; /* DRBG entropy + nonce buffer. */

	if (prng.initialized == CRACEN_PRNG_INITIALIZED) {
		return PSA_SUCCESS;
	}

	nrf_security_mutex_lock(cracen_prng_trng_mutex);
	safe_memset(&prng, sizeof(prng), 0, sizeof(prng));

	/* Get the entropy used to seed the DRBG */
	sx_err = trng_get_entropy(entropy, sizeof(entropy));

	if (sx_err != SX_OK) {
		goto exit;
	}

	psa_status_t status = ctr_drbg_update(entropy);

	if (status != PSA_SUCCESS) {
		sx_err = SX_ERR_PLATFORM_ERROR;
		goto exit;
	}

	/* Erase the entropy seed from memory after usage to protect against leakage. */
	safe_memset(entropy, sizeof(entropy), 0, CRACEN_PRNG_ENTROPY_SIZE + CRACEN_PRNG_NONCE_SIZE);

	prng.reseed_counter = 1;
	prng.initialized = CRACEN_PRNG_INITIALIZED;

exit:
	nrf_security_mutex_unlock(cracen_prng_trng_mutex);

	return silex_statuscodes_to_psa(sx_err);
}

static psa_status_t cracen_reseed(void)
{
	psa_status_t status;

	/* DRBG entropy + nonce buffer. */
	uint8_t entropy[CRACEN_PRNG_ENTROPY_SIZE + CRACEN_PRNG_NONCE_SIZE];
	int sx_err = trng_get_entropy(entropy, sizeof(entropy));

	if (sx_err) {
		return PSA_ERROR_HARDWARE_FAILURE;
	}
	status = ctr_drbg_update(entropy);
	if (status != PSA_SUCCESS) {
		return status;
	}
	safe_memset(entropy, sizeof(entropy), 0, CRACEN_PRNG_ENTROPY_SIZE + CRACEN_PRNG_NONCE_SIZE);
	prng.reseed_counter = 0;
	return PSA_SUCCESS;
}

psa_status_t cracen_get_random(cracen_prng_context_t *context, uint8_t *output, size_t output_size)
{
	(void)context;
	int sx_status;
	psa_status_t psa_status = PSA_SUCCESS;
	size_t len_left = output_size;
	size_t number_of_blocks = DIV_ROUND_UP(output_size, SX_BLKCIPHER_AES_BLK_SZ);

	if (output_size > 0 && output == NULL) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	if (output_size > PSA_BITS_TO_BYTES(MAX_BITS_PER_REQUEST)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	nrf_security_mutex_lock(cracen_prng_trng_mutex);

	if (prng.reseed_counter == 0) {
		/* Zephyr mutexes allow the same thread to lock a
		 * mutex multiple times. So we can call cracen_init_random
		 * here even though we hold the mutex.
		 */
		psa_status = cracen_init_random(context);
		if (psa_status != PSA_SUCCESS) {
			nrf_security_mutex_unlock(cracen_prng_trng_mutex);
			return psa_status;
		}
	}

	if (prng.reseed_counter + number_of_blocks >= RESEED_INTERVAL) {
		psa_status = cracen_reseed();
		if (psa_status != PSA_SUCCESS) {
			nrf_security_mutex_unlock(cracen_prng_trng_mutex);
			return psa_status;
		}
	}

	sx_status = sx_hw_reserve(NULL, SX_HW_RESERVE_DEFAULT);
	if (sx_status != SX_OK) {
		nrf_security_mutex_unlock(cracen_prng_trng_mutex);
		return silex_statuscodes_to_psa(sx_status);
	}

	ALIGN_ON_STACK(uint8_t, temp, CTR_DRBG_BATCH_SZ, CRACEN_STACK_BUF_ALIGN);

	while (len_left > 0) {
		size_t num_blocks =
			MIN(DIV_ROUND_UP(len_left, SX_BLKCIPHER_AES_BLK_SZ), CTR_DRBG_BATCH_BLOCKS);
		size_t cur_len = MIN(len_left, num_blocks * SX_BLKCIPHER_AES_BLK_SZ);

		sx_status = ctr_drbg_blocks(temp, num_blocks);
		if (sx_status != SX_OK) {
			psa_status = silex_statuscodes_to_psa(sx_status);
			goto exit;
		}

		memcpy(output, temp, cur_len);
		len_left -= cur_len;
		output += cur_len;
	}

	/* The update runs in the same reservation as the output blocks */
	psa_status = ctr_drbg_update_reserved(NULL);

exit:
	safe_memzero(temp, CTR_DRBG_BATCH_SZ);
	sx_hw_release(NULL);
	nrf_security_mutex_unlock(cracen_prng_trng_mutex);
	return psa_status;
}

psa_status_t cracen_free_random(cracen_prng_context_t *context)
{
	(void)context;

	nrf_security_mutex_lock(cracen_prng_trng_mutex);
	safe_memset(&prng, sizeof(prng), 0, sizeof(prng));
	nrf_security_mutex_unlock(cracen_prng_trng_mutex);

	return PSA_SUCCESS;
}


psa_status_t cracen_get_trng(uint8_t *output, size_t output_size)
{
	int sx_err;

	if (output == NULL || output_size == 0) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}

	nrf_security_mutex_lock(cracen_prng_trng_mutex);
	sx_err = trng_get_entropy(output, output_size);
	nrf_security_mutex_unlock(cracen_prng_trng_mutex);

	return silex_statuscodes_to_psa(sx_err);
}
