/* SPDX-License-Identifier: BSD-2-Clause */
/* Copyright (c) 2026 Authors of shirudo */
#ifndef SHIRUDO_TPM_TEST_H
#define SHIRUDO_TPM_TEST_H

#include <tss2/tss2_esys.h>

TSS2_RC __wrap_Esys_TestParms(struct ESYS_CONTEXT *esys, ESYS_TR shandle1,
			      ESYS_TR shandle2, ESYS_TR shandle3,
			      const TPMT_PUBLIC_PARMS *parms);

TSS2_RC __wrap_Esys_TR_FromTPMPublic(struct ESYS_CONTEXT *esys, TPM2_HANDLE index,
				     ESYS_TR shandle1, ESYS_TR shandle2,
				     ESYS_TR shandle3, ESYS_TR *object);

TSS2_RC __wrap_Esys_NV_ReadPublic(struct ESYS_CONTEXT *esys, ESYS_TR nv,
				  ESYS_TR shandle1, ESYS_TR shandle2,
				  ESYS_TR shandle3, TPM2B_NV_PUBLIC **pub,
				  TPM2B_NAME **name);

TSS2_RC __wrap_Esys_NV_Read(struct ESYS_CONTEXT *esys, ESYS_TR auth, ESYS_TR nv,
			    ESYS_TR shandle1, ESYS_TR shandle2,
			    ESYS_TR shandle3, UINT16 size, UINT16 offset,
			    TPM2B_MAX_NV_BUFFER **data);

#endif /* SHIRUDO_TPM_TEST_H */
