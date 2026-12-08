// I7565CPM.h : main header file for the I7565CPM DLL
//

#ifndef __I7565_CPM_HEADER__
#define __I7565_CPM_HEADER__

#include <stdint.h>  // uint8_t/uint16_t/uint32_t: заголовок больше не требует windows.h

// Конвенция вызова экспортов: на x64 соглашение одно — CALLBACK пуст
// (windows.h не требуется); на 32-битной Windows экспорты Win32-DLL —
// __stdcall (классика WinAPI, как в 32-битном драйвере), поэтому там
// CALLBACK раскрывается в __stdcall.
#ifndef CALLBACK
#if defined(_WIN32) && !defined(_WIN64)
#define CALLBACK __stdcall
#else
#define CALLBACK
#endif
#endif

#ifdef __cplusplus
extern "C" {
#endif

// Экспорт символов: Windows — dllexport/dllimport; POSIX — стандартная
// видимостью default только для API (сборка .so идёт с -fvisibility=hidden,
// внутренние классы ядра наружу не выходят).
#if defined(_WIN32)
#ifdef I7565CPM_API_EXPORTS
#define I7565CPM_API extern "C" __declspec(dllexport)
#else
#define I7565CPM_API extern "C" __declspec(dllimport)
#endif
#else
#define I7565CPM_API extern "C" __attribute__((visibility("default")))
#endif

// [рефакторинг] Контекст: один контекст = один открытый COM-порт со своим
// полным состоянием мастера (таблицы PDO/SDO, очереди событий, ISR, потоки).
// Создаётся I7565CPM_CreateContext, содержимое — внутреннее.
typedef struct CPM_CTX CPM_CTX;

// CANopen Master Error Code Define
#define CPM_NoError 0

#define CPM_OpenComErr 2
#define CPM_ComPortErr 3
#define CPM_MasterFull 4
#define CPM_ConfigErr 5
#define CPM_MasterInitErr 6
#define CPM_MasterNotInit 7
#define CPM_ListenMode 8
#define CPM_NodeErr 9
#define CPM_NodeExist 10
#define CPM_AddModeErr 11
#define CPM_TxBusy 12
#define CPM_UnknowCmd 13
#define CPM_CmdReceErr 14
#define CPM_DataEmpty 15
#define CPM_MemAllocErr 16
#define CPM_SendCycMsgErr 17
#define CPM_StatusErr 18

#define CPM_SetGuardErr 20
#define CPM_SetHbeatErr 21
#define CPM_SegLenErr 22
#define CPM_SegToggleErr 23
#define CPM_SegWriteErr 24
#define CPM_Abort 25
#define CPM_PDOLenErr 26
#define CPM_COBIDErr 27
#define CPM_PDOInstErr 28
#define CPM_PDODynaErr 29
#define CPM_PDONumErr 30
#define CPM_PDOSetErr 31
#define CPM_PDOEntryErr 32
#define CPM_SetCobIdErr 33
#define CPM_CycFullErr 34
#define CPM_Timeout 35
#define CPM_DataLenErr 36

#define CPM_SendLose 38
#define CPM_SendCmdErr 39
#define CPM_Wait 40
#define CPM_Processing 41

#define CPM_LoadEDSErr 50
#define CPM_EDSFormatErr 51

//////// CANopen Master NMTErr Event Define
#define CPM_Node_Guarding_Event 1
#define CPM_Heartbeat_Event 2

////////////////////////////////////////////////////////////////

////////////////////////////////////////
//	I-7565-CPM function library
////////////////////////////////////////

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetVersion
// Description: Return I7565CPM.dll version
// Parameter: void
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetVersion(void);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_SetFunctionTimeout
// Description: Set function timeout
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  FunTimeout: Max timeout ms of per function
////////////////////////////////////////
I7565CPM_API void CALLBACK I7565CPM_SetFunctionTimeout(CPM_CTX *Ctx, uint8_t ComPort,
                                                       uint32_t FunTimeout);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_InitMaster
// Description: Initial Master, must be call once before all others function
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: 0 is for normal Master, 1 ~ 127 are for Master of slave-mode.
//					The slave-mode Master has node id and can be controled by other
//CANopen device. 					We have provided some ISR function for user to do this. 			  BaudRate: 0 ~ 7 ==> 10 k ~
//1000 k bps 			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode = 1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_InitMaster(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint8_t BaudRate, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ShutdownMaster
// Description: Let I-7565-CPM shutdown (reset)
// Parameter: ComPort: I-7565-CPM USB Com Port
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ShutdownMaster(CPM_CTX *Ctx, uint8_t ComPort);

////////////////////////////////////////
// Driver Version: 2.02
// Firmware Version: 2.01
// Function: I7565CPM_MasterSendBootupMsg
// Description: Let I-7565-CPM send a boot up message (only for Master Node >= 1)
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_MasterSendBootupMsg(CPM_CTX *Ctx, uint8_t ComPort,
                                                            uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_GetCANStatus
// Description: Get CAN error status of the I-7565-CPM
// Parameter: ComPort: I-7565-CPM USB Com Port
//            *bStatus: get CAN error status
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetCANStatus(CPM_CTX *Ctx, uint8_t ComPort,
                                                     uint8_t *bStatus);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SetMasterMode
// Description: Set Master to normal mode or listen mode
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Mode: 0 is normal mode (default), 1 is listen mode (default)
//					If set the Master to listen mode, the Master will can't send any
//CANopen message 			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode = 1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SetMasterMode(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Mode,
                                                      uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetMasterMode
// Description: Get Master mode
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      *Mode: 0 is normal mode (default), 1 is listen mode
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMasterMode(CPM_CTX *Ctx, uint8_t ComPort, uint8_t *Mode,
                                                      uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetFirmwareVersion
// Description: Get I7565CPM firmware version
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  *Fir_Ver: I-7565-CPM firmware version
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetFirmwareVersion(CPM_CTX *Ctx, uint8_t ComPort,
                                                           uint16_t *Fir_Ver, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_EDS_Load
// Description: Load EDS File
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node
//			  *FilePath: EDS file path (ex: "\\Temp\\ABC.EDS")
//			  DelayTime: After send a CAN message will delay some time
//			  ResTimeout: Set CAN message timeout
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_EDS_Load(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                 char *FilePath, uint16_t DelayTime,
                                                 uint16_t ResTimeout, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_AddNode
// Description: Add Slave Node to Master
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node
//            AddMode: 1:Auto Add Node, 2:Add Manual
//			  DelayTime: After send a CAN message will delay some time
//			  ResTimeout: Set CAN message timeout
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_AddNode(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                uint8_t AddMode, uint16_t DelayTime,
                                                uint16_t ResTimeout, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_RemoveNode
// Description: Remove Slave Node from Master
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveNode(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_RemoveAndResetNode
// Description: Remove Slave and then Reset Node from Master
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveAndResetNode(CPM_CTX *Ctx, uint8_t ComPort,
                                                           uint8_t Node, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.03
// Firmware Version: 2.02
// Function: I7565CPM_DelayAndResponseTimeout
// Description: Change delay time and response timeout value of the node
// Parameter:  ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  DelayTime: After send a CAN message will delay some time
//			  ResTimeout: Set CAN message timeout
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_DelayAndResponseTimeout(CPM_CTX *Ctx, uint8_t ComPort,
                                                                uint8_t Node, uint16_t DelayTime,
                                                                uint16_t ResTimeout,
                                                                uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ScanNode
// Description: Scan real node id on the CANopen bus
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      S_Node: Start scan node id
//			  E_Node: End scan node id
//					  If S_Node > E_Node or E_Node = 0, will scan all node id
//(1~127) 			  *NodeList: 16 uint8_t Array. Return Node Id List of the CANopen Bus. Each bit represents a
//slave node 			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode = 1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ScanNode(CPM_CTX *Ctx, uint8_t ComPort, uint8_t S_Node,
                                                 uint8_t E_Node, uint8_t *NodeList,
                                                 uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetNodeList
// Description: Get Node Id List of the Master had added
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  *NodeList: 16 uint8_t Array. Return Node Id List of the Master had added. Each
//bit represents a slave node 			  BlockMode: Function Mode: Non-block function mode = 0, Block function
//mode = 1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetNodeList(CPM_CTX *Ctx, uint8_t ComPort,
                                                    uint8_t *NodeList, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_NMTChangeState
// Description: Set Node State
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  State: NMT State
//			        (1:Operation mode, 2:Stop mode, 128:Pre-operation mode, 129:Reset node,
//130:Reset communication) 			  BlockMode: Function Mode: Non-block function mode = 0, Block function
//mode = 1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_NMTChangeState(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                       uint8_t State, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_NMTGetState
// Description: Get Node State
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  *State: Return NMT State
//					 (4:Stop mode, 5:Operation mode, 127:Pre-operation mode)
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_NMTGetState(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                    uint8_t *State, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_NMTGuarding
// Description: Start Guarding
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  GuardTime: set index 0x100C
//						(Master will send Guarding message per GuardTime
//ms). 			  LiftTime: set index 0x100D 						(If Master doesn't receive Guarding response over LiftTime times,
//it will timeout and Node_Guarding_Event occur) 						(The Guarding timeout = GuardTime * LiftTime )
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
// Note 1: It is not allowed for one slave to use both Guarding protocol and Heartbeat protocol at
// the same time. Node 2: In listen mode, the function will listen the Guarding message send from
// other Master to slave on the CANopen bus.
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_NMTGuarding(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                    uint16_t GuardTime, uint8_t LiftTime,
                                                    uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_NMTHeartbeat
// Description: Start Heartbeat
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  ProduceTime: set index 0x1017
//			  ConsumeTime: Timeout of Heartbeat
//						   (ConsumeTime must more then ProduceTime)
//						   (If Master doesn't receive slave Heartbeat over ConsumeTime
//ms, it will timeout and Heartbeat_Event occur) 			  BlockMode: Function Mode: Non-block function mode =
//0, Block function mode = 1
// Note: It is not allowed for one slave to use both Guarding protocol and Heartbeat protocol at the
// same time. Node 2: In listen mode, the function will listen only and can't start Heartbeat
// protocol. So Heartbeat protocol must start from other Master.
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_NMTHeartbeat(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t ProduceTime, uint16_t ConsumeTime,
                                                     uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SDOReadData
// Description: SDO Read Data
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  Index: Index of Object Dectionary
//			  SubIndex: SubIndex of Object Dectionary
//			  *RDLen: Response Data Length
//			  *RData: Response Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SDOReadData(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                    uint16_t Index, uint8_t SubIndex,
                                                    uint32_t *RDLen, uint8_t *RData,
                                                    uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SDOReadFile
// Description: SDO Read File. After I7565CPM_SDOReadData, if the data length is more than 1024
// bytes,
//				user need uses this function to read the SDO data file.
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node
//			  Index: Index of Object Dectionary
//			  SubIndex: SubIndex of Object Dectionary
//			  Start: Start position to read the SDO data file
//			  Len: Max read byte
//			  RDLen: Return read data length
//			  RData: Return data
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SDOReadFile(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                    uint16_t Index, uint8_t SubIndex,
                                                    uint32_t Start, uint32_t Len, uint32_t *RDLen,
                                                    uint8_t *RData);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SDOWriteData
// Description: SDO Write Data
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  Index: Index of Object Dectionary
//			  SubIndex: SubIndex of Object Dectionary
//			  TDLen: Write Data Length
//			  *TData: Write Data
//			  *RDLen: Response Data Length
//			  *RData: Response Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SDOWriteData(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t Index, uint8_t SubIndex,
                                                     uint32_t TDLen, uint8_t *TData,
                                                     uint16_t *RDLen, uint8_t *RData,
                                                     uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SDOAbortTransmit
// Description: Send SDO Abort Message
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Index: Index of Object Dectionary
//			  SubIndex: SubIndex of Object Dectionary
//			  TData:  Abort Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SDOAbortTransmit(CPM_CTX *Ctx, uint8_t ComPort,
                                                         uint8_t Node, uint16_t Index,
                                                         uint8_t SubIndex, uint32_t TData,
                                                         uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_PDOWrite
// Description: Output PDO data
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cob Id
//			  Offset: Start data offset
//			  DLen: Data Length
//			  *Data: PDO Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDOWrite(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                 uint8_t Offset, uint8_t DLen, uint8_t *Data,
                                                 uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.02
// Firmware Version: 2.01
// Function: I7565CPM_PDOWrite_Fast
// Description: Output PDO data directly
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cob Id
//			  Offset: Start data offset
//			  DLen: Data Length
//			  Data: PDO Data
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDOWrite_Fast(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                      uint8_t Offset, uint8_t DLen, uint8_t *Data);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_PDORemote
// Description: Remote PDO data
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cob Id
//			  *DLen: Response Data Length
//			  *Data: Response PDO Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDORemote(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                  uint8_t *DLen, uint8_t *RData, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.02
// Firmware Version: 2.01
// Function: I7565CPM_PDORemote_Fast
// Description: Send requst to remote PDO data, but do not check the response
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cob Id
//			  DLen: Data Length
//			  Data: PDO Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDORemote_Fast(CPM_CTX *Ctx, uint8_t ComPort,
                                                       uint16_t Cobid);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_SetPDORemotePolling
// Description: Set PDO polling list for remote PDO (max 125 PDO one time)
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      PDOCnt: Total PDO number that want to be polling
//			  Cobid: PDO list that want to be polling
//			  PollingTime: Min. polling Time
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SetPDORemotePolling(CPM_CTX *Ctx, uint8_t ComPort,
                                                            uint8_t PDOCnt, uint16_t *Cobid,
                                                            uint16_t PollingTime,
                                                            uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetPDOLastData
// Description: Get PDO last data
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cob Id
//			  *IsNew: Is new data, 0 is old data, 1 is new data
//			  *DLen: Get PDO Data Length
//			  *Data: Get PDO Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetPDOLastData(CPM_CTX *Ctx, uint8_t ComPort,
                                                       uint16_t Cobid, uint8_t *IsNew,
                                                       uint8_t *DLen, uint8_t *RData,
                                                       uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_GetMultiPDOData
// Description: Get multi PDO data (this function can get max 25 PDO data every times)
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      PDOCnt: Total PDO number that want to get
//		      Cobid: All PDO Cob Id that want to get
//			  IsNew: Is new data, 0 is old data, 1 is new data
//			  DLen: PDO Data Length
//			  Data: PDO Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMultiPDOData(CPM_CTX *Ctx, uint8_t ComPort,
                                                        uint8_t PDOCnt, uint16_t *Cobid,
                                                        uint8_t *IsNew, uint8_t *DLen,
                                                        uint8_t *Data, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetRxPDOID
// Description: Get Rx PDO Cob ID List of slave
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  *PDO_Cnt: Response RxPDO ID total number
//			  *Id_List: Response *PDO_Cnt number RxPDO ID List
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetRxPDOID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint8_t *PDO_Cnt, uint16_t *Id_List,
                                                   uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetTxPDOID
// Description: Get Tx PDO Cob ID List of slave
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  *PDO_Cnt: Response TxPDO ID total number
//			  *Id_List: Response *PDO_Cnt number TxPDO ID List
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetTxPDOID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint8_t *PDO_Cnt, uint16_t *Id_List,
                                                   uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_InstallPDO
// Description: Install PDO ID to Master
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  RxTx: 0 is RxPDO, 1 is TxPDO
//			  PDO_No: PDO No. 0 ~ 511
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallPDO(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint16_t Cobid, uint8_t RxTx, uint16_t PDO_No,
                                                   uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_DynamicPDO
// Description: Dynamic PDO Mapping to Master
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  RxTx: 0 is RxPDO, 1 is TxPDO
//			  Entry: Mapping Entry
//			  EntryData: Mapping Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_DynamicPDO(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                   uint16_t Cobid, uint8_t RxTx, uint8_t Entry,
                                                   uint32_t EntryData, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_RemovePDO
// Description: Remove POD Entry
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  Entry: Remove Entry, 0 is for whole PDO
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_RemovePDO(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                  uint16_t Cobid, uint8_t Entry, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ChangePDOID
// Description: Change POD ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Old_Cobid: Old Cobid
//			  New_Cobid: Want to change to New Cobid
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ChangePDOID(CPM_CTX *Ctx, uint8_t ComPort,
                                                    uint16_t Old_Cobid, uint16_t New_Cobid,
                                                    uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetPDOMapInfo
// Description: Change POD ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Cobid: PDO Cobid
//            *PDONo: PDO No
//			  *RxTx: 0 is RxPDO, 1 is TxPDO
//			  *Tx_Type: Transmission Type
//			  *Event_Timer: Event Timer
//			  *Entry_Cnt: Total entry number
//			  *Map_Data: Mapping Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetPDOMapInfo(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                      uint16_t *PDONo, uint8_t *RxTx,
                                                      uint8_t *Tx_Type, uint16_t *Event_Timer,
                                                      uint8_t *Entry_Cnt, uint32_t *Map_Data,
                                                      uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_InstallPDO_List (Virtual List)
// Description: Install PDO and Mapping PDO Data to Master List.
//				This function like I7565CPM_InstallPDO_List, but it only build a virtual
//PDO let Master 				can control the PDO. The virtual PDO is not the real node slave necessarily.
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  RxTx: 0 is RxPDO, 1 is TxPDO
//			  PDO_No: PDO No.
//			  Tx_Type: Set transmission type
//			  Event_Timer: Set event timer
//			  EntryUse: Total Mapping Entry
//			  *EntryData: uint32_t array for Total Mapping Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallPDO_List(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                        uint16_t Cobid, uint8_t RxTx,
                                                        uint16_t PDO_No, uint8_t Tx_Type,
                                                        uint16_t Event_Timer, uint8_t EntryUse,
                                                        uint32_t *EntryData, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_RemovePDO_List (Virtual List)
// Description: Remove PDO build from I7565CPM_InstallPDO_List function
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  Entry: Remove Entry, 0 is for whole PDO
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_RemovePDO_List(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                       uint16_t Cobid, uint8_t Entry,
                                                       uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_PDOUseEntry
// Description: Change useful entry
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Cobid: PDO Cob ID
//			  Entry: useful entry
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDOUseEntry(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                    uint8_t Entry, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_PDOTxType
// Description: Set PDO Transmission Type
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Cobid: PDO Cob ID
//			  Tx_Type: Transmission Type
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDOTxType(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                  uint8_t Tx_Type, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_PDOEventTimer
// Description: Set PDO Event Timer
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Cobid: PDO Cob ID
//			  Timer: Event Timer
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////

I7565CPM_API uint16_t CALLBACK I7565CPM_PDOEventTimer(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                      uint16_t Timer, uint8_t BlockMode);
////////////////////////////////////////
// Driver Version: 2.03
// Firmware Version: 2.02
// Function: I7565CPM_PDOInhibitTime
// Description: Set PDO Inhibit Time
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Cobid: PDO Cob ID
//			  Time: Inhibit Time
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_PDOInhibitTime(CPM_CTX *Ctx, uint8_t ComPort,
                                                       uint16_t Cobid, uint16_t Time,
                                                       uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ChangeSYNCID
// Description: Change SYNC ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  Cobid: SYNC ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ChangeSYNCID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SetSYNC_List (Virtual List)
// Description: Set or Change SYNC ID from Master
//				The function only build a virtual SYNC ID let Master can control it.
//				The virtual SYNC ID is not the real one necessarily.
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SetSYNC_List(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetSYNCID
// Description: Get SYNC ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  *Cobid: SYNC ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetSYNCID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                  uint16_t *Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SendSYNCMsg
// Description: Send SYNC message, most send 5 different SYNC at the same time
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Cobid: SYNC ID
//			  Timer: Cyclic timer, 0 is stop or send 1 time SYNC message
//			  Times: Cyclic times, 0 is always contiune
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SendSYNCMsg(CPM_CTX *Ctx, uint8_t ComPort, uint16_t Cobid,
                                                    uint16_t Timer, uint32_t Times,
                                                    uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: CPM_GetCyclicSYNCInfo
// Description: Get Cyclic SYNC Info
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  *Cobid: 5 uint16_t Array, SYNC ID
//			  *Timer: 5 uint16_t Array, Cyclic timer, 0 is stop or 1 time and
//			  *Times: 5 uint32_t Array, Cyclic times, 0 is always contiune
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetCyclicSYNCInfo(CPM_CTX *Ctx, uint8_t ComPort,
                                                          uint16_t *Cobid, uint16_t *Timer,
                                                          uint32_t *Times, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ChangeEMCYID
// Description: Change EMCY ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node Id
//			  Cobid: EMCY ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ChangeEMCYID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_SetEMCY_List (Virtual List)
// Description: Set or Change EMCY ID from Master
//				The function only build a virtual EMCY ID let Master can control it.
//				The virtual EMCY ID is not the real one necessarily.
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  Cobid: PDO Cob ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_SetEMCY_List(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint16_t Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetEMCYID
// Description: Get EMCY ID
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  Node: Slave Node
//			  *Cobid: EMCY ID
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetEMCYID(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                  uint16_t *Cobid, uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.01
// Firmware Version: 2.01
// Function: I7565CPM_ReadLastEMCY
// Description: Get last message of the slave node
// Parameter: ComPort: I-7565-CPM USB Com Port
//		      Node: Slave Node Id
//			  *IsNew: Is new data, 0 is old data, 1 is new data
//			  *Data: EMCY Data
//			  BlockMode: Function Mode: Non-block function mode = 0, Block function mode =
//1
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ReadLastEMCY(CPM_CTX *Ctx, uint8_t ComPort, uint8_t Node,
                                                     uint8_t *IsNew, uint8_t *RData,
                                                     uint8_t BlockMode);

////////////////////////////////////////
// Driver Version: 2.02
// Firmware Version: 2.01
// Function: I7565CPM_GetBootUpNodeAfterAdd
// Description: Get Boot up message after add node
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *Node: Slave Node Id
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetBootUpNodeAfterAdd(CPM_CTX *Ctx, uint8_t *ComPort,
                                                              uint8_t *Node);

// I7565CPM_InstallBootUpISR:
// Driver Version: 2.02
// Firmware Version: 2.01
// After called I7565CPM_InstallBootUpISR to install Boot ISR function.
// When the Master received a Boot up message send from other slave device witch
// had been added to the Master by calling I7565CPM_AddNode, the Boot up ISR will be executed.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallBootUpISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                         void (*BOOTISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveBootUpISR(CPM_CTX *Ctx, uint8_t ComPort);

// I7565CPM_InstallRxSDOISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// After called I7565CPM_InstallEMCYISR to install EMCY ISR function.
// When the Master received a EMCY message send from other slave device witch
// had been added to the Master by calling I7565CPM_AddNode, the EMCY ISR will be executed.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallEMCYISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                       void (*EMCYISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveEMCYISR(CPM_CTX *Ctx, uint8_t ComPort);

// I7565CPM_InstallNMTErrISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// After called I7565CPM_InstallNMTErrISR to install NMTErr ISR function.
// When the Master occured a Node_Guarding_Event or Heartbeat_Event, the NMTErr ISR will be
// executed.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallNMTErrISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                         void (*NMTERRISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveNMTErrISR(CPM_CTX *Ctx, uint8_t ComPort);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetEMCYData
// Description: Get EMCY data received from the I-7565-CPM
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *Node: Slave Node Id
//			  *Data: EMCY Data
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetEMCYData(CPM_CTX *Ctx, uint8_t *ComPort, uint8_t *Node,
                                                    uint8_t *Data);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetNMTError
// Description: Get NMT Error Control message from CANopen slave.
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *Node: Slave Node Id
//			  *NMTErrMode: Get NMT Error mode
//                         If Node_Guarding_Event, Mode = CPM_Node_Guarding_Event
//                         And if Heartbeat_Event, Mode = CPM_Heartbeat_Event
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetNMTError(CPM_CTX *Ctx, uint8_t *ComPort, uint8_t *Node,
                                                    uint8_t *NMTErrMode);

///////////////////////////////////////////////////////////////////////////////////////////////////
// Following ISR Funtions are only for Master with node id > 0.
// It means if the "Node" parameter of I7565CPM_InitMaster is 0, the following functions will
// useless.
///////////////////////////////////////////////////////////////////////////////////////////////////

// I7565CPM_InstallReadSDOISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// If the Master had called I7565CPM_InitMaster to initial Master with node n (128 > n > 0).
// After installed I7565CPM_InstallReadSDOISR, when the Master received a Read RxSDO message
// (message Cob ID is 0x600+n) and the Master will produce an interrupt to execute the RSDOISR ISR
// function.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallReadSDOISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                          void (*RSDOISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveReadSDOISR(CPM_CTX *Ctx, uint8_t ComPort);

// I7565CPM_InstallWriteSDOISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// If the Master had called I7565CPM_InitMaster to initial Master with node n (128 > n > 0).
// After installed I7565CPM_InstallWriteSDOISR, when the Master received a Write RxSDO message
// (message Cob ID is 0x600+n) and the Master will produce an interrupt to execute the WSDOISR ISR
// function.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallWriteSDOISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                           void (*WSDOISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveWriteSDOISR(CPM_CTX *Ctx, uint8_t ComPort);

// I7565CPM_InstallRxPDOISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// If the Master had called I7565CPM_InitMaster to initial Master with node n (128 > n > 0).
// And if the Master also had called I7565CPM_InstallPDO_List to install a RxPDO to itself (ex: PDO
// Cob ID is 0x200+n). After installed I7565CPM_InstallRxPDOISR, when the Master received the RxPDO
// message and the Master will produce an interrupt to execute the RXPDOISR ISR function.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallRxPDOISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                        void (*RXPDOISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveRxPDOISR(CPM_CTX *Ctx, uint8_t ComPort);

// I7565CPM_InstallRemotePDOISR:
// Driver Version: 2.00
// Firmware Version: 2.01
// If the Master had called I7565CPM_InitMaster to initial Master with node n (128 > n > 0).
// And if the Master also had called I7565CPM_InstallPDO_List to install a TxPDO to itself (ex: PDO
// Cob ID is 0x180+n). After installed I7565CPM_InstallRemotePDOISR, when the Master received the
// TxPDO message and the Master will produce an interrupt to execute the REMOTEPDOISR ISR function.
I7565CPM_API uint16_t CALLBACK I7565CPM_InstallRemotePDOISR(CPM_CTX *Ctx, uint8_t ComPort,
                                                            void (*REMOTEPDOISR)());
I7565CPM_API uint16_t CALLBACK I7565CPM_RemoveRemotePDOISR(CPM_CTX *Ctx, uint8_t ComPort);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetMasterReadSDOEvent
// Description: Get the Read SDO message for Master node id.
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *Index: Index of Object Dectionary
//			  *SubIndex: SubIndex of Object Dectionary
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMasterReadSDOEvent(CPM_CTX *Ctx, uint8_t *ComPort,
                                                              uint16_t *Index, uint8_t *SubIndex);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetMasterWriteSDOEvent
// Description: Get the Write SDO message for Master node id.
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *Index: Index of Object Dectionary
//			  *SubIndex: SubIndex of Object Dectionary
//			  *WLen: Write Data Length
//			  *WData: Write Data
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMasterWriteSDOEvent(CPM_CTX *Ctx, uint8_t *ComPort,
                                                               uint16_t *Index, uint8_t *SubIndex,
                                                               uint8_t *WLen, uint8_t *WData);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ResponseMasterSDO
// Description: Response SDO message from I7565CPM
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  ResType: Response read/write to SDO message (0 is read response, 1 is write
//response) 			  Index: Response Index of Object Dectionary 			  SubIndex: Response SubIndex of Object
//Dectionary 			  Len: Response data length (0 ~ 4) (Note: Write response must 0-byte) 			  *Data: Response
//data array (max. 4-bytes)
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ResponseMasterSDO(CPM_CTX *Ctx, uint8_t ComPort,
                                                          uint8_t ResType, uint16_t Index,
                                                          uint8_t SubIndex, uint8_t Len,
                                                          uint8_t *Data);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetMasterRemotePDOEvent
// Description: Get the Remote PDO message for Master's PDO COB-ID.
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *CobId: PDO Cob Id
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMasterRemotePDOEvent(CPM_CTX *Ctx, uint8_t *ComPort,
                                                                uint16_t *CobId);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_GetMasterRxPDOEvent
// Description: Get the Write PDO message for Master's PDO COB-ID.
// Parameter: *ComPort: I-7565-CPM USB Com Port
//		      *CobId: PDO Cob Id
//			  *WLen: Write Data Length
//			  *WData: Write Data
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_GetMasterRxPDOEvent(CPM_CTX *Ctx, uint8_t *ComPort,
                                                            uint16_t *CobId, uint8_t *WLen,
                                                            uint8_t *WData);

////////////////////////////////////////
// Driver Version: 2.00
// Firmware Version: 2.01
// Function: I7565CPM_ResponseMasterPDO
// Description: Response remote PDO message from I7565CPM
// Parameter: ComPort: I-7565-CPM USB Com Port
//			  CobId: Response remote PDO Cob Id
//			  Len: Response data length (1 ~ 8)
//			  *Data: Response data array (max. 8-bytes)
////////////////////////////////////////
I7565CPM_API uint16_t CALLBACK I7565CPM_ResponseMasterPDO(CPM_CTX *Ctx, uint8_t ComPort,
                                                          uint16_t CobId, uint8_t Len,
                                                          uint8_t *Data);

//*****************************************************************************
// [рефакторинг] Управление контекстами: один контекст = один открытый порт.
// Первый I7565CPM_InitMaster привязывает ComPort к контексту; вызовы с чужим
// ComPort возвращают CPM_MasterNotInit. ShutdownMaster отвязывает порт.
//*****************************************************************************

I7565CPM_API uint16_t CALLBACK I7565CPM_CreateContext(CPM_CTX **Ctx);
// Создать контекст. 0 = ок, 16 (CPM_MemAllocErr) = не хватило памяти.

I7565CPM_API uint16_t CALLBACK I7565CPM_DestroyContext(CPM_CTX *Ctx);
// Уничтожить контекст (закрывает порт, если привязан). 0 = ок.

#ifdef __cplusplus
}
#endif

#endif  // __I7565_CPM_HEADER__