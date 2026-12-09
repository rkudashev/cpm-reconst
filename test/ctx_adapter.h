// [сгенерировано re_scripts/gen_ctx_adapter.py] Адаптер старых сигнатур
// каркаса (g_api, typedef P_*) к ctx-API реконструкции, где экспорты принимают
// CPM_CTX* первым параметром, а номер порта не передаётся (один контекст =
// один порт; исключение — I7565CPM_InitMaster, привязывающий порт). Для
// оригинальной DLL адаптер прозрачен: probe по экспорту
// I7565CPM_CreateContext, и если его нет — указатели binds напрямую.
#ifndef CTX_ADAPTER_H
#define CTX_ADAPTER_H

#include <windows.h>
#include "harness.h"

struct CPM_CTX;   // непрозрачный тип (полное определение внутри DLL)

static bool g_ctxMode = false;          // true: загружена реконструкция с ctx-API
static CPM_CTX *g_cctx = NULL;          // единственный контекст каркаса (живёт до выхода)
static HMODULE g_dllModule = NULL;      // модуль загруженной DLL (для smoke-сценариев)
// Зеркало привязки порта (в ctx-API писал бы сам DLL в исходящий *ComPort):
// InitMaster ok -> номер порта, ShutdownMaster ok -> 0.
static BYTE g_portBound = 0;

typedef void (CALLBACK *P_SetFunctionTimeout_Ctx)(CPM_CTX*, DWORD);
typedef WORD (CALLBACK *P_InitMaster_Ctx)(CPM_CTX*, BYTE, BYTE, BYTE, BYTE);
typedef WORD (CALLBACK *P_ShutdownMaster_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_MasterSendBootupMsg_Ctx)(CPM_CTX*, BYTE);
typedef WORD (CALLBACK *P_GetCANStatus_Ctx)(CPM_CTX*, BYTE *);
typedef WORD (CALLBACK *P_SetMasterMode_Ctx)(CPM_CTX*, BYTE, BYTE);
typedef WORD (CALLBACK *P_GetMasterMode_Ctx)(CPM_CTX*, BYTE *, BYTE);
typedef WORD (CALLBACK *P_GetFirmwareVersion_Ctx)(CPM_CTX*, WORD *, BYTE);
typedef WORD (CALLBACK *P_EDS_Load_Ctx)(CPM_CTX*, BYTE, char *, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_AddNode_Ctx)(CPM_CTX*, BYTE, BYTE, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_RemoveNode_Ctx)(CPM_CTX*, BYTE, BYTE);
typedef WORD (CALLBACK *P_RemoveAndResetNode_Ctx)(CPM_CTX*, BYTE, BYTE);
typedef WORD (CALLBACK *P_DelayAndResponseTimeout_Ctx)(CPM_CTX*, BYTE, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_ScanNode_Ctx)(CPM_CTX*, BYTE, BYTE, BYTE *, BYTE);
typedef WORD (CALLBACK *P_GetNodeList_Ctx)(CPM_CTX*, BYTE *, BYTE);
typedef WORD (CALLBACK *P_NMTChangeState_Ctx)(CPM_CTX*, BYTE, BYTE, BYTE);
typedef WORD (CALLBACK *P_NMTGetState_Ctx)(CPM_CTX*, BYTE, BYTE *, BYTE);
typedef WORD (CALLBACK *P_NMTGuarding_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, BYTE);
typedef WORD (CALLBACK *P_NMTHeartbeat_Ctx)(CPM_CTX*, BYTE, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_SDOReadData_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, DWORD *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_SDOReadFile_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, DWORD, DWORD, DWORD *, BYTE *);
typedef WORD (CALLBACK *P_SDOWriteData_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, DWORD, BYTE *, WORD *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_SDOAbortTransmit_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, DWORD, BYTE);
typedef WORD (CALLBACK *P_PDOWrite_Ctx)(CPM_CTX*, WORD, BYTE, BYTE, BYTE *, BYTE);
typedef WORD (CALLBACK *P_PDOWrite_Fast_Ctx)(CPM_CTX*, WORD, BYTE, BYTE, BYTE *);
typedef WORD (CALLBACK *P_PDORemote_Ctx)(CPM_CTX*, WORD, BYTE *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_PDORemote_Fast_Ctx)(CPM_CTX*, WORD);
typedef WORD (CALLBACK *P_SetPDORemotePolling_Ctx)(CPM_CTX*, BYTE, WORD *, WORD, BYTE);
typedef WORD (CALLBACK *P_GetPDOLastData_Ctx)(CPM_CTX*, WORD, BYTE *, BYTE *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_GetMultiPDOData_Ctx)(CPM_CTX*, BYTE, WORD *, BYTE *, BYTE *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_GetRxPDOID_Ctx)(CPM_CTX*, BYTE, BYTE *, WORD *, BYTE);
typedef WORD (CALLBACK *P_GetTxPDOID_Ctx)(CPM_CTX*, BYTE, BYTE *, WORD *, BYTE);
typedef WORD (CALLBACK *P_InstallPDO_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, WORD, BYTE);
typedef WORD (CALLBACK *P_DynamicPDO_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, BYTE, DWORD, BYTE);
typedef WORD (CALLBACK *P_RemovePDO_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, BYTE);
typedef WORD (CALLBACK *P_ChangePDOID_Ctx)(CPM_CTX*, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_GetPDOMapInfo_Ctx)(CPM_CTX*, WORD, WORD *, BYTE *, BYTE *, WORD *, BYTE *, DWORD *, BYTE);
typedef WORD (CALLBACK *P_InstallPDO_List_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, WORD, BYTE, WORD, BYTE, DWORD *, BYTE);
typedef WORD (CALLBACK *P_RemovePDO_List_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, BYTE);
typedef WORD (CALLBACK *P_PDOUseEntry_Ctx)(CPM_CTX*, WORD, BYTE, BYTE);
typedef WORD (CALLBACK *P_PDOTxType_Ctx)(CPM_CTX*, WORD, BYTE, BYTE);
typedef WORD (CALLBACK *P_PDOEventTimer_Ctx)(CPM_CTX*, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_PDOInhibitTime_Ctx)(CPM_CTX*, WORD, WORD, BYTE);
typedef WORD (CALLBACK *P_ChangeSYNCID_Ctx)(CPM_CTX*, BYTE, WORD, BYTE);
typedef WORD (CALLBACK *P_SetSYNC_List_Ctx)(CPM_CTX*, BYTE, WORD, BYTE);
typedef WORD (CALLBACK *P_GetSYNCID_Ctx)(CPM_CTX*, BYTE, WORD *, BYTE);
typedef WORD (CALLBACK *P_SendSYNCMsg_Ctx)(CPM_CTX*, WORD, WORD, DWORD, BYTE);
typedef WORD (CALLBACK *P_GetCyclicSYNCInfo_Ctx)(CPM_CTX*, WORD *, WORD *, DWORD *, BYTE);
typedef WORD (CALLBACK *P_ChangeEMCYID_Ctx)(CPM_CTX*, BYTE, WORD, BYTE);
typedef WORD (CALLBACK *P_SetEMCY_List_Ctx)(CPM_CTX*, BYTE, WORD, BYTE);
typedef WORD (CALLBACK *P_GetEMCYID_Ctx)(CPM_CTX*, BYTE, WORD *, BYTE);
typedef WORD (CALLBACK *P_ReadLastEMCY_Ctx)(CPM_CTX*, BYTE, BYTE *, BYTE *, BYTE);
typedef WORD (CALLBACK *P_GetBootUpNodeAfterAdd_Ctx)(CPM_CTX*, BYTE *);
typedef WORD (CALLBACK *P_InstallBootUpISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveBootUpISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallEMCYISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveEMCYISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallNMTErrISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveNMTErrISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallReadSDOISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveReadSDOISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallWriteSDOISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveWriteSDOISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallRxPDOISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveRxPDOISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_InstallRemotePDOISR_Ctx)(CPM_CTX*, void (*)());
typedef WORD (CALLBACK *P_RemoveRemotePDOISR_Ctx)(CPM_CTX*);
typedef WORD (CALLBACK *P_GetEMCYData_Ctx)(CPM_CTX*, BYTE *, BYTE *);
typedef WORD (CALLBACK *P_GetNMTError_Ctx)(CPM_CTX*, BYTE *, BYTE *);
typedef WORD (CALLBACK *P_GetMasterReadSDOEvent_Ctx)(CPM_CTX*, WORD *, BYTE *);
typedef WORD (CALLBACK *P_GetMasterWriteSDOEvent_Ctx)(CPM_CTX*, WORD *, BYTE *, BYTE *, BYTE *);
typedef WORD (CALLBACK *P_GetMasterRemotePDOEvent_Ctx)(CPM_CTX*, WORD *);
typedef WORD (CALLBACK *P_GetMasterRxPDOEvent_Ctx)(CPM_CTX*, WORD *, BYTE *, BYTE *);
typedef WORD (CALLBACK *P_ResponseMasterSDO_Ctx)(CPM_CTX*, BYTE, WORD, BYTE, BYTE, BYTE *);
typedef WORD (CALLBACK *P_ResponseMasterPDO_Ctx)(CPM_CTX*, WORD, BYTE, BYTE *);
typedef WORD (CALLBACK *P_CreateContext_Ctx)(CPM_CTX**);
typedef WORD (CALLBACK *P_DestroyContext_Ctx)(CPM_CTX*);

// Таблица ctx-экспортов
struct CtxApi
{
    P_SetFunctionTimeout_Ctx                SetFunctionTimeout;
    P_InitMaster_Ctx                InitMaster;
    P_ShutdownMaster_Ctx                ShutdownMaster;
    P_MasterSendBootupMsg_Ctx                MasterSendBootupMsg;
    P_GetCANStatus_Ctx                GetCANStatus;
    P_SetMasterMode_Ctx                SetMasterMode;
    P_GetMasterMode_Ctx                GetMasterMode;
    P_GetFirmwareVersion_Ctx                GetFirmwareVersion;
    P_EDS_Load_Ctx                EDS_Load;
    P_AddNode_Ctx                AddNode;
    P_RemoveNode_Ctx                RemoveNode;
    P_RemoveAndResetNode_Ctx                RemoveAndResetNode;
    P_DelayAndResponseTimeout_Ctx                DelayAndResponseTimeout;
    P_ScanNode_Ctx                ScanNode;
    P_GetNodeList_Ctx                GetNodeList;
    P_NMTChangeState_Ctx                NMTChangeState;
    P_NMTGetState_Ctx                NMTGetState;
    P_NMTGuarding_Ctx                NMTGuarding;
    P_NMTHeartbeat_Ctx                NMTHeartbeat;
    P_SDOReadData_Ctx                SDOReadData;
    P_SDOReadFile_Ctx                SDOReadFile;
    P_SDOWriteData_Ctx                SDOWriteData;
    P_SDOAbortTransmit_Ctx                SDOAbortTransmit;
    P_PDOWrite_Ctx                PDOWrite;
    P_PDOWrite_Fast_Ctx                PDOWrite_Fast;
    P_PDORemote_Ctx                PDORemote;
    P_PDORemote_Fast_Ctx                PDORemote_Fast;
    P_SetPDORemotePolling_Ctx                SetPDORemotePolling;
    P_GetPDOLastData_Ctx                GetPDOLastData;
    P_GetMultiPDOData_Ctx                GetMultiPDOData;
    P_GetRxPDOID_Ctx                GetRxPDOID;
    P_GetTxPDOID_Ctx                GetTxPDOID;
    P_InstallPDO_Ctx                InstallPDO;
    P_DynamicPDO_Ctx                DynamicPDO;
    P_RemovePDO_Ctx                RemovePDO;
    P_ChangePDOID_Ctx                ChangePDOID;
    P_GetPDOMapInfo_Ctx                GetPDOMapInfo;
    P_InstallPDO_List_Ctx                InstallPDO_List;
    P_RemovePDO_List_Ctx                RemovePDO_List;
    P_PDOUseEntry_Ctx                PDOUseEntry;
    P_PDOTxType_Ctx                PDOTxType;
    P_PDOEventTimer_Ctx                PDOEventTimer;
    P_PDOInhibitTime_Ctx                PDOInhibitTime;
    P_ChangeSYNCID_Ctx                ChangeSYNCID;
    P_SetSYNC_List_Ctx                SetSYNC_List;
    P_GetSYNCID_Ctx                GetSYNCID;
    P_SendSYNCMsg_Ctx                SendSYNCMsg;
    P_GetCyclicSYNCInfo_Ctx                GetCyclicSYNCInfo;
    P_ChangeEMCYID_Ctx                ChangeEMCYID;
    P_SetEMCY_List_Ctx                SetEMCY_List;
    P_GetEMCYID_Ctx                GetEMCYID;
    P_ReadLastEMCY_Ctx                ReadLastEMCY;
    P_GetBootUpNodeAfterAdd_Ctx                GetBootUpNodeAfterAdd;
    P_InstallBootUpISR_Ctx                InstallBootUpISR;
    P_RemoveBootUpISR_Ctx                RemoveBootUpISR;
    P_InstallEMCYISR_Ctx                InstallEMCYISR;
    P_RemoveEMCYISR_Ctx                RemoveEMCYISR;
    P_InstallNMTErrISR_Ctx                InstallNMTErrISR;
    P_RemoveNMTErrISR_Ctx                RemoveNMTErrISR;
    P_InstallReadSDOISR_Ctx                InstallReadSDOISR;
    P_RemoveReadSDOISR_Ctx                RemoveReadSDOISR;
    P_InstallWriteSDOISR_Ctx                InstallWriteSDOISR;
    P_RemoveWriteSDOISR_Ctx                RemoveWriteSDOISR;
    P_InstallRxPDOISR_Ctx                InstallRxPDOISR;
    P_RemoveRxPDOISR_Ctx                RemoveRxPDOISR;
    P_InstallRemotePDOISR_Ctx                InstallRemotePDOISR;
    P_RemoveRemotePDOISR_Ctx                RemoveRemotePDOISR;
    P_GetEMCYData_Ctx                GetEMCYData;
    P_GetNMTError_Ctx                GetNMTError;
    P_GetMasterReadSDOEvent_Ctx                GetMasterReadSDOEvent;
    P_GetMasterWriteSDOEvent_Ctx                GetMasterWriteSDOEvent;
    P_GetMasterRemotePDOEvent_Ctx                GetMasterRemotePDOEvent;
    P_GetMasterRxPDOEvent_Ctx                GetMasterRxPDOEvent;
    P_ResponseMasterSDO_Ctx                ResponseMasterSDO;
    P_ResponseMasterPDO_Ctx                ResponseMasterPDO;
    P_CreateContext_Ctx     CreateContext;
    P_DestroyContext_Ctx    DestroyContext;
};

static CtxApi g_capi;

static CPM_CTX *EnsureCtx(void)
{
    if (g_cctx == NULL) {
        WORD r = g_capi.CreateContext(&g_cctx);
        if (r != 0 || g_cctx == NULL) {
            printf("CreateContext failed: %u\n", (unsigned)r);
            exit(3);
        }
    }
    return g_cctx;
}

static void W_SetFunctionTimeout(BYTE a0, DWORD a1)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    g_capi.SetFunctionTimeout(EnsureCtx(), a1);
}

static WORD W_InitMaster(BYTE a0, BYTE a1, BYTE a2, BYTE a3)
{
    WORD r = g_capi.InitMaster(EnsureCtx(), a0, a1, a2, a3);
    if (r == 0)
        g_portBound = a0;  // зеркало ctx->com.port()
    return r;
}

static WORD W_ShutdownMaster(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    WORD r = g_capi.ShutdownMaster(EnsureCtx());
    if (r == 0)
        g_portBound = 0;  // порт отвязан
    return r;
}

static WORD W_MasterSendBootupMsg(BYTE a0, BYTE a1)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.MasterSendBootupMsg(EnsureCtx(), a1);
}

static WORD W_GetCANStatus(BYTE a0, BYTE * a1)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetCANStatus(EnsureCtx(), a1);
}

static WORD W_SetMasterMode(BYTE a0, BYTE a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SetMasterMode(EnsureCtx(), a1, a2);
}

static WORD W_GetMasterMode(BYTE a0, BYTE * a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetMasterMode(EnsureCtx(), a1, a2);
}

static WORD W_GetFirmwareVersion(BYTE a0, WORD * a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetFirmwareVersion(EnsureCtx(), a1, a2);
}

static WORD W_EDS_Load(BYTE a0, BYTE a1, char * a2, WORD a3, WORD a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.EDS_Load(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_AddNode(BYTE a0, BYTE a1, BYTE a2, WORD a3, WORD a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.AddNode(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_RemoveNode(BYTE a0, BYTE a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveNode(EnsureCtx(), a1, a2);
}

static WORD W_RemoveAndResetNode(BYTE a0, BYTE a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveAndResetNode(EnsureCtx(), a1, a2);
}

static WORD W_DelayAndResponseTimeout(BYTE a0, BYTE a1, WORD a2, WORD a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.DelayAndResponseTimeout(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_ScanNode(BYTE a0, BYTE a1, BYTE a2, BYTE * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ScanNode(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetNodeList(BYTE a0, BYTE * a1, BYTE a2)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetNodeList(EnsureCtx(), a1, a2);
}

static WORD W_NMTChangeState(BYTE a0, BYTE a1, BYTE a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.NMTChangeState(EnsureCtx(), a1, a2, a3);
}

static WORD W_NMTGetState(BYTE a0, BYTE a1, BYTE * a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.NMTGetState(EnsureCtx(), a1, a2, a3);
}

static WORD W_NMTGuarding(BYTE a0, BYTE a1, WORD a2, BYTE a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.NMTGuarding(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_NMTHeartbeat(BYTE a0, BYTE a1, WORD a2, WORD a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.NMTHeartbeat(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_SDOReadData(BYTE a0, BYTE a1, WORD a2, BYTE a3, DWORD * a4, BYTE * a5, BYTE a6)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SDOReadData(EnsureCtx(), a1, a2, a3, a4, a5, a6);
}

static WORD W_SDOReadFile(BYTE a0, BYTE a1, WORD a2, BYTE a3, DWORD a4, DWORD a5, DWORD * a6, BYTE * a7)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SDOReadFile(EnsureCtx(), a1, a2, a3, a4, a5, a6, a7);
}

static WORD W_SDOWriteData(BYTE a0, BYTE a1, WORD a2, BYTE a3, DWORD a4, BYTE * a5, WORD * a6, BYTE * a7, BYTE a8)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SDOWriteData(EnsureCtx(), a1, a2, a3, a4, a5, a6, a7, a8);
}

static WORD W_SDOAbortTransmit(BYTE a0, BYTE a1, WORD a2, BYTE a3, DWORD a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SDOAbortTransmit(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_PDOWrite(BYTE a0, WORD a1, BYTE a2, BYTE a3, BYTE * a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOWrite(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_PDOWrite_Fast(BYTE a0, WORD a1, BYTE a2, BYTE a3, BYTE * a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOWrite_Fast(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_PDORemote(BYTE a0, WORD a1, BYTE * a2, BYTE * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDORemote(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_PDORemote_Fast(BYTE a0, WORD a1)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDORemote_Fast(EnsureCtx(), a1);
}

static WORD W_SetPDORemotePolling(BYTE a0, BYTE a1, WORD * a2, WORD a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SetPDORemotePolling(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetPDOLastData(BYTE a0, WORD a1, BYTE * a2, BYTE * a3, BYTE * a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetPDOLastData(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_GetMultiPDOData(BYTE a0, BYTE a1, WORD * a2, BYTE * a3, BYTE * a4, BYTE * a5, BYTE a6)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetMultiPDOData(EnsureCtx(), a1, a2, a3, a4, a5, a6);
}

static WORD W_GetRxPDOID(BYTE a0, BYTE a1, BYTE * a2, WORD * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetRxPDOID(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetTxPDOID(BYTE a0, BYTE a1, BYTE * a2, WORD * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetTxPDOID(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_InstallPDO(BYTE a0, BYTE a1, WORD a2, BYTE a3, WORD a4, BYTE a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallPDO(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_DynamicPDO(BYTE a0, BYTE a1, WORD a2, BYTE a3, BYTE a4, DWORD a5, BYTE a6)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.DynamicPDO(EnsureCtx(), a1, a2, a3, a4, a5, a6);
}

static WORD W_RemovePDO(BYTE a0, BYTE a1, WORD a2, BYTE a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemovePDO(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_ChangePDOID(BYTE a0, WORD a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ChangePDOID(EnsureCtx(), a1, a2, a3);
}

static WORD W_GetPDOMapInfo(BYTE a0, WORD a1, WORD * a2, BYTE * a3, BYTE * a4, WORD * a5, BYTE * a6, DWORD * a7, BYTE a8)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetPDOMapInfo(EnsureCtx(), a1, a2, a3, a4, a5, a6, a7, a8);
}

static WORD W_InstallPDO_List(BYTE a0, BYTE a1, WORD a2, BYTE a3, WORD a4, BYTE a5, WORD a6, BYTE a7, DWORD * a8, BYTE a9)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallPDO_List(EnsureCtx(), a1, a2, a3, a4, a5, a6, a7, a8, a9);
}

static WORD W_RemovePDO_List(BYTE a0, BYTE a1, WORD a2, BYTE a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemovePDO_List(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_PDOUseEntry(BYTE a0, WORD a1, BYTE a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOUseEntry(EnsureCtx(), a1, a2, a3);
}

static WORD W_PDOTxType(BYTE a0, WORD a1, BYTE a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOTxType(EnsureCtx(), a1, a2, a3);
}

static WORD W_PDOEventTimer(BYTE a0, WORD a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOEventTimer(EnsureCtx(), a1, a2, a3);
}

static WORD W_PDOInhibitTime(BYTE a0, WORD a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.PDOInhibitTime(EnsureCtx(), a1, a2, a3);
}

static WORD W_ChangeSYNCID(BYTE a0, BYTE a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ChangeSYNCID(EnsureCtx(), a1, a2, a3);
}

static WORD W_SetSYNC_List(BYTE a0, BYTE a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SetSYNC_List(EnsureCtx(), a1, a2, a3);
}

static WORD W_GetSYNCID(BYTE a0, BYTE a1, WORD * a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetSYNCID(EnsureCtx(), a1, a2, a3);
}

static WORD W_SendSYNCMsg(BYTE a0, WORD a1, WORD a2, DWORD a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SendSYNCMsg(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetCyclicSYNCInfo(BYTE a0, WORD * a1, WORD * a2, DWORD * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetCyclicSYNCInfo(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_ChangeEMCYID(BYTE a0, BYTE a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ChangeEMCYID(EnsureCtx(), a1, a2, a3);
}

static WORD W_SetEMCY_List(BYTE a0, BYTE a1, WORD a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.SetEMCY_List(EnsureCtx(), a1, a2, a3);
}

static WORD W_GetEMCYID(BYTE a0, BYTE a1, WORD * a2, BYTE a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.GetEMCYID(EnsureCtx(), a1, a2, a3);
}

static WORD W_ReadLastEMCY(BYTE a0, BYTE a1, BYTE * a2, BYTE * a3, BYTE a4)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ReadLastEMCY(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetBootUpNodeAfterAdd(BYTE * a0, BYTE * a1)
{
    *a0 = g_portBound;
    return g_capi.GetBootUpNodeAfterAdd(EnsureCtx(), a1);
}

static WORD W_InstallBootUpISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallBootUpISR(EnsureCtx(), a1);
}

static WORD W_RemoveBootUpISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveBootUpISR(EnsureCtx());
}

static WORD W_InstallEMCYISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallEMCYISR(EnsureCtx(), a1);
}

static WORD W_RemoveEMCYISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveEMCYISR(EnsureCtx());
}

static WORD W_InstallNMTErrISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallNMTErrISR(EnsureCtx(), a1);
}

static WORD W_RemoveNMTErrISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveNMTErrISR(EnsureCtx());
}

static WORD W_InstallReadSDOISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallReadSDOISR(EnsureCtx(), a1);
}

static WORD W_RemoveReadSDOISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveReadSDOISR(EnsureCtx());
}

static WORD W_InstallWriteSDOISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallWriteSDOISR(EnsureCtx(), a1);
}

static WORD W_RemoveWriteSDOISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveWriteSDOISR(EnsureCtx());
}

static WORD W_InstallRxPDOISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallRxPDOISR(EnsureCtx(), a1);
}

static WORD W_RemoveRxPDOISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveRxPDOISR(EnsureCtx());
}

static WORD W_InstallRemotePDOISR(BYTE a0, void (*a1)())
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.InstallRemotePDOISR(EnsureCtx(), a1);
}

static WORD W_RemoveRemotePDOISR(BYTE a0)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.RemoveRemotePDOISR(EnsureCtx());
}

static WORD W_GetEMCYData(BYTE * a0, BYTE * a1, BYTE * a2)
{
    *a0 = g_portBound;
    return g_capi.GetEMCYData(EnsureCtx(), a1, a2);
}

static WORD W_GetNMTError(BYTE * a0, BYTE * a1, BYTE * a2)
{
    *a0 = g_portBound;
    return g_capi.GetNMTError(EnsureCtx(), a1, a2);
}

static WORD W_GetMasterReadSDOEvent(BYTE * a0, WORD * a1, BYTE * a2)
{
    *a0 = g_portBound;
    return g_capi.GetMasterReadSDOEvent(EnsureCtx(), a1, a2);
}

static WORD W_GetMasterWriteSDOEvent(BYTE * a0, WORD * a1, BYTE * a2, BYTE * a3, BYTE * a4)
{
    *a0 = g_portBound;
    return g_capi.GetMasterWriteSDOEvent(EnsureCtx(), a1, a2, a3, a4);
}

static WORD W_GetMasterRemotePDOEvent(BYTE * a0, WORD * a1)
{
    *a0 = g_portBound;
    return g_capi.GetMasterRemotePDOEvent(EnsureCtx(), a1);
}

static WORD W_GetMasterRxPDOEvent(BYTE * a0, WORD * a1, BYTE * a2, BYTE * a3)
{
    *a0 = g_portBound;
    return g_capi.GetMasterRxPDOEvent(EnsureCtx(), a1, a2, a3);
}

static WORD W_ResponseMasterSDO(BYTE a0, BYTE a1, WORD a2, BYTE a3, BYTE a4, BYTE * a5)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ResponseMasterSDO(EnsureCtx(), a1, a2, a3, a4, a5);
}

static WORD W_ResponseMasterPDO(BYTE a0, WORD a1, BYTE a2, BYTE * a3)
{
    (void)a0;  // ComPort: в ctx-API не передаётся
    return g_capi.ResponseMasterPDO(EnsureCtx(), a1, a2, a3);
}

// Probe и привязка. Возвращает true, если каркас должен работать в ctx-режиме.
bool BindCtxApi(HMODULE h)
{
    g_dllModule = h;
    if (GetProcAddress(h, "I7565CPM_CreateContext") == NULL)
        return false;                     // оригинальная DLL — старый API напрямую

    g_ctxMode = true;
    #define CLOAD(f) \
        *(FARPROC *)&g_capi.f = GetProcAddress(h, "I7565CPM_" #f); \
        if (!g_capi.f) { printf("export not found: I7565CPM_%s\n", #f); return false; }
    CLOAD(SetFunctionTimeout)
    CLOAD(InitMaster)
    CLOAD(ShutdownMaster)
    CLOAD(MasterSendBootupMsg)
    CLOAD(GetCANStatus)
    CLOAD(SetMasterMode)
    CLOAD(GetMasterMode)
    CLOAD(GetFirmwareVersion)
    CLOAD(EDS_Load)
    CLOAD(AddNode)
    CLOAD(RemoveNode)
    CLOAD(RemoveAndResetNode)
    CLOAD(DelayAndResponseTimeout)
    CLOAD(ScanNode)
    CLOAD(GetNodeList)
    CLOAD(NMTChangeState)
    CLOAD(NMTGetState)
    CLOAD(NMTGuarding)
    CLOAD(NMTHeartbeat)
    CLOAD(SDOReadData)
    CLOAD(SDOReadFile)
    CLOAD(SDOWriteData)
    CLOAD(SDOAbortTransmit)
    CLOAD(PDOWrite)
    CLOAD(PDOWrite_Fast)
    CLOAD(PDORemote)
    CLOAD(PDORemote_Fast)
    CLOAD(SetPDORemotePolling)
    CLOAD(GetPDOLastData)
    CLOAD(GetMultiPDOData)
    CLOAD(GetRxPDOID)
    CLOAD(GetTxPDOID)
    CLOAD(InstallPDO)
    CLOAD(DynamicPDO)
    CLOAD(RemovePDO)
    CLOAD(ChangePDOID)
    CLOAD(GetPDOMapInfo)
    CLOAD(InstallPDO_List)
    CLOAD(RemovePDO_List)
    CLOAD(PDOUseEntry)
    CLOAD(PDOTxType)
    CLOAD(PDOEventTimer)
    CLOAD(PDOInhibitTime)
    CLOAD(ChangeSYNCID)
    CLOAD(SetSYNC_List)
    CLOAD(GetSYNCID)
    CLOAD(SendSYNCMsg)
    CLOAD(GetCyclicSYNCInfo)
    CLOAD(ChangeEMCYID)
    CLOAD(SetEMCY_List)
    CLOAD(GetEMCYID)
    CLOAD(ReadLastEMCY)
    CLOAD(GetBootUpNodeAfterAdd)
    CLOAD(InstallBootUpISR)
    CLOAD(RemoveBootUpISR)
    CLOAD(InstallEMCYISR)
    CLOAD(RemoveEMCYISR)
    CLOAD(InstallNMTErrISR)
    CLOAD(RemoveNMTErrISR)
    CLOAD(InstallReadSDOISR)
    CLOAD(RemoveReadSDOISR)
    CLOAD(InstallWriteSDOISR)
    CLOAD(RemoveWriteSDOISR)
    CLOAD(InstallRxPDOISR)
    CLOAD(RemoveRxPDOISR)
    CLOAD(InstallRemotePDOISR)
    CLOAD(RemoveRemotePDOISR)
    CLOAD(GetEMCYData)
    CLOAD(GetNMTError)
    CLOAD(GetMasterReadSDOEvent)
    CLOAD(GetMasterWriteSDOEvent)
    CLOAD(GetMasterRemotePDOEvent)
    CLOAD(GetMasterRxPDOEvent)
    CLOAD(ResponseMasterSDO)
    CLOAD(ResponseMasterPDO)
    CLOAD(CreateContext)          CLOAD(DestroyContext)
    #undef CLOAD

    // GetVersion — без состояния, сигнатура не менялась: binds напрямую
    *(FARPROC *)&g_api.GetVersion = GetProcAddress(h, "I7565CPM_GetVersion");
    if (!g_api.GetVersion) { printf("export not found: I7565CPM_GetVersion\n"); return false; }
    g_api.SetFunctionTimeout = &W_SetFunctionTimeout;
    g_api.InitMaster = &W_InitMaster;
    g_api.ShutdownMaster = &W_ShutdownMaster;
    g_api.MasterSendBootupMsg = &W_MasterSendBootupMsg;
    g_api.GetCANStatus = &W_GetCANStatus;
    g_api.SetMasterMode = &W_SetMasterMode;
    g_api.GetMasterMode = &W_GetMasterMode;
    g_api.GetFirmwareVersion = &W_GetFirmwareVersion;
    g_api.EDS_Load = &W_EDS_Load;
    g_api.AddNode = &W_AddNode;
    g_api.RemoveNode = &W_RemoveNode;
    g_api.RemoveAndResetNode = &W_RemoveAndResetNode;
    g_api.DelayAndResponseTimeout = &W_DelayAndResponseTimeout;
    g_api.ScanNode = &W_ScanNode;
    g_api.GetNodeList = &W_GetNodeList;
    g_api.NMTChangeState = &W_NMTChangeState;
    g_api.NMTGetState = &W_NMTGetState;
    g_api.NMTGuarding = &W_NMTGuarding;
    g_api.NMTHeartbeat = &W_NMTHeartbeat;
    g_api.SDOReadData = &W_SDOReadData;
    g_api.SDOReadFile = &W_SDOReadFile;
    g_api.SDOWriteData = &W_SDOWriteData;
    g_api.SDOAbortTransmit = &W_SDOAbortTransmit;
    g_api.PDOWrite = &W_PDOWrite;
    g_api.PDOWrite_Fast = &W_PDOWrite_Fast;
    g_api.PDORemote = &W_PDORemote;
    g_api.PDORemote_Fast = &W_PDORemote_Fast;
    g_api.SetPDORemotePolling = &W_SetPDORemotePolling;
    g_api.GetPDOLastData = &W_GetPDOLastData;
    g_api.GetMultiPDOData = &W_GetMultiPDOData;
    g_api.GetRxPDOID = &W_GetRxPDOID;
    g_api.GetTxPDOID = &W_GetTxPDOID;
    g_api.InstallPDO = &W_InstallPDO;
    g_api.DynamicPDO = &W_DynamicPDO;
    g_api.RemovePDO = &W_RemovePDO;
    g_api.ChangePDOID = &W_ChangePDOID;
    g_api.GetPDOMapInfo = &W_GetPDOMapInfo;
    g_api.InstallPDO_List = &W_InstallPDO_List;
    g_api.RemovePDO_List = &W_RemovePDO_List;
    g_api.PDOUseEntry = &W_PDOUseEntry;
    g_api.PDOTxType = &W_PDOTxType;
    g_api.PDOEventTimer = &W_PDOEventTimer;
    g_api.PDOInhibitTime = &W_PDOInhibitTime;
    g_api.ChangeSYNCID = &W_ChangeSYNCID;
    g_api.SetSYNC_List = &W_SetSYNC_List;
    g_api.GetSYNCID = &W_GetSYNCID;
    g_api.SendSYNCMsg = &W_SendSYNCMsg;
    g_api.GetCyclicSYNCInfo = &W_GetCyclicSYNCInfo;
    g_api.ChangeEMCYID = &W_ChangeEMCYID;
    g_api.SetEMCY_List = &W_SetEMCY_List;
    g_api.GetEMCYID = &W_GetEMCYID;
    g_api.ReadLastEMCY = &W_ReadLastEMCY;
    g_api.GetBootUpNodeAfterAdd = &W_GetBootUpNodeAfterAdd;
    g_api.InstallBootUpISR = &W_InstallBootUpISR;
    g_api.RemoveBootUpISR = &W_RemoveBootUpISR;
    g_api.InstallEMCYISR = &W_InstallEMCYISR;
    g_api.RemoveEMCYISR = &W_RemoveEMCYISR;
    g_api.InstallNMTErrISR = &W_InstallNMTErrISR;
    g_api.RemoveNMTErrISR = &W_RemoveNMTErrISR;
    g_api.InstallReadSDOISR = &W_InstallReadSDOISR;
    g_api.RemoveReadSDOISR = &W_RemoveReadSDOISR;
    g_api.InstallWriteSDOISR = &W_InstallWriteSDOISR;
    g_api.RemoveWriteSDOISR = &W_RemoveWriteSDOISR;
    g_api.InstallRxPDOISR = &W_InstallRxPDOISR;
    g_api.RemoveRxPDOISR = &W_RemoveRxPDOISR;
    g_api.InstallRemotePDOISR = &W_InstallRemotePDOISR;
    g_api.RemoveRemotePDOISR = &W_RemoveRemotePDOISR;
    g_api.GetEMCYData = &W_GetEMCYData;
    g_api.GetNMTError = &W_GetNMTError;
    g_api.GetMasterReadSDOEvent = &W_GetMasterReadSDOEvent;
    g_api.GetMasterWriteSDOEvent = &W_GetMasterWriteSDOEvent;
    g_api.GetMasterRemotePDOEvent = &W_GetMasterRemotePDOEvent;
    g_api.GetMasterRxPDOEvent = &W_GetMasterRxPDOEvent;
    g_api.ResponseMasterSDO = &W_ResponseMasterSDO;
    g_api.ResponseMasterPDO = &W_ResponseMasterPDO;
    return true;
}

// Доступ для smoke-сценариев (ctx2): модуль DLL и признак ctx-режима.
HMODULE HarnessModule(void) { return g_dllModule; }
bool CtxModeActive(void)    { return g_ctxMode; }

#endif // CTX_ADAPTER_H
