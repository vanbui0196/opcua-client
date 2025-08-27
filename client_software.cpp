#include <open62541/client.h>
#include <open62541/client_config_default.h>
#include <open62541/client_highlevel.h>
#include <open62541/client_highlevel_async.h>
#include <open62541/plugin/log_stdout.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>

#include <array>
#include <functional>
#include <iomanip>
#include <iostream>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <variant>
#include <vector>

#include "cert_parser.h"
extern "C" {
#include "fips202.h"
}
#include "mldsa.h"

using namespace std::literals;

using ReceivingDataType = std::variant<std::vector<uint8_t>, std::string>;

static volatile UA_Boolean running = true;

/**
 * @brief Signal handling
 *
 * @param sign
 */
static void stopHandler(int sign) {
    UA_LOG_INFO(UA_Log_Stdout, UA_LOGCATEGORY_CLIENT,
                "Receiving software interrupt. Exiting...");
    running = false;
}

// structure for holding data of reading
typedef struct {
    std::string rawDataString;
    std::vector<UA_Byte> signature;
    bool isValid;
} SensorData_t;

/**
 * @brief reading the raw value
 *
 * @param client pointer to the client reading
 * @param rawDataNodeId node id of the raw data
 * @param transsmitedData string will holding the value
 * @return UA_StatusCode status return value
 */
UA_StatusCode fetchRawValue(UA_Client *client, UA_NodeId rawDataNodeId,
                            ReceivingDataType &transsmitedData) {
    UA_StatusCode return_status = UA_STATUSCODE_BAD;
    // Check of the data is the transmit data
    if (std::holds_alternative<std::string>(transsmitedData)) {
        std::string &rawData = std::get<std::string>(transsmitedData);

        // Create the variant for reading
        UA_Variant data_from_tcp;
        UA_Variant_init(&data_from_tcp);

        // Read the server value attribute
        return_status =
            UA_Client_readValueAttribute(client, rawDataNodeId, &data_from_tcp);

        if ((UA_STATUSCODE_GOOD == return_status) &&
            data_from_tcp.type == &UA_TYPES[UA_TYPES_STRING]) {
            UA_String *transmitString = (UA_String *)data_from_tcp.data;
            // load transmitted data into the string
            rawData =
                std::string(reinterpret_cast<char *>(transmitString->data),
                            transmitString->length);
        }
        // clear the variant
        UA_Variant_clear(&data_from_tcp);
    } else {
        return_status = UA_STATUSCODE_BAD;
    }
    return return_status;
}

/**
 * @brief Reading the signature
 *
 * @param client client id
 * @param sigNodeId nodeid of the signature
 * @param sigData
 * @return UA_StatusCode
 */
UA_StatusCode fetchSignature(UA_Client *client, UA_NodeId sigNodeId,
                             ReceivingDataType &sigData) {
    UA_StatusCode return_status = UA_STATUSCODE_BAD;
    if (std::holds_alternative<std::vector<uint8_t>>(sigData)) {
        UA_Variant dataVariant;
        UA_Variant_init(&dataVariant);

        // Get the vector reference
        std::vector<uint8_t> &signatureRef =
            std::get<std::vector<uint8_t>>(sigData);

        // Read the value from opc ua
        return_status =
            UA_Client_readValueAttribute(client, sigNodeId, &dataVariant);

        if ((UA_STATUSCODE_GOOD == return_status) &&
            (dataVariant.type == &UA_TYPES[UA_TYPES_BYTE])) {
            // Only process when data is
            if (false == UA_Variant_isScalar(&dataVariant)) {
                // get the data and length
                UA_Byte *dataPtr = (UA_Byte *)dataVariant.data;
                size_t sigLength = dataVariant.arrayLength;

                // return to main buffer
                signatureRef =
                    std::vector<UA_Byte>(dataPtr, dataPtr + sigLength);
            } else {
                // Do nothing -> since this is the case that isn't expected
            }
        } else {
            // Clear the vector since there are nothing to read
            signatureRef.clear();
        }
    }
    return return_status;
}

typedef struct {
    UA_NodeId id;
    ReceivingDataType data;
    std::function<UA_StatusCode(UA_Client *, UA_NodeId, ReceivingDataType &)>
        fn_ptr;
} UA_NodeData_t;

UA_NodeData_t UA_Client_Node[]{
    /* Raw Data from String */
    {.id = UA_NODEID_STRING(
         1, const_cast<char *>("current.sensor.rawdata.string")),
     .data = std::string{},
     .fn_ptr = fetchRawValue},
    /* Signature node */
    {
        .id =
            UA_NODEID_STRING(1, const_cast<char *>("current.sensor.signature")),
        .data = std::vector<uint8_t>{},
        .fn_ptr = fetchSignature,
    }};

SensorData_t OpcUA_Client_ReadData(UA_Client *client) {
    SensorData_t readingResult;
    bool dataValid{true};

    UA_NodeId stringNodeId = UA_NODEID_STRING(
        1, const_cast<char *>("current.sensor.rawdata.string"));
    UA_NodeId signatureNodeId =
        UA_NODEID_STRING(1, const_cast<char *>("current.sensor.signature"));

    ReceivingDataType rawData = std::string{};
    UA_StatusCode status = fetchRawValue(client, stringNodeId, rawData);

    // Coppy the data back to the value
    if ((status == UA_STATUSCODE_GOOD) &&
        std::holds_alternative<std::string>(rawData)) {
        // Fetch the data back to the std::string
        readingResult.rawDataString = std::get<std::string>(rawData);
    } else {
        dataValid = false;
    }

    ReceivingDataType sigData = std::vector<uint8_t>{};
    status = fetchSignature(client, signatureNodeId, sigData);
    if ((status == UA_STATUSCODE_GOOD) &&
        (std::holds_alternative<std::vector<uint8_t>>(sigData))) {
        readingResult.signature = std::get<std::vector<UA_Byte>>(sigData);
    } else {
        dataValid = false;
    }

    readingResult.isValid = dataValid;
    return readingResult;
}

int main(int argc, char *argv[]) {
    // Register the signals
    signal(SIGINT, stopHandler);
    signal(SIGTERM, stopHandler);

    // Define the server URL
    const char *serverUrl = "opc.tcp://192.168.178.93:4840";
    if (argc > 1) {
        serverUrl = argv[1];
    }

    // Create the client
    UA_Client *client = UA_Client_new();
    UA_ClientConfig_setDefault(UA_Client_getConfig(client));

    // Connect client to server
    UA_StatusCode status = UA_Client_connect(client, serverUrl);

    if (status != UA_STATUSCODE_GOOD) {
        UA_LOG_ERROR(UA_Log_Stdout, UA_LOGCATEGORY_CLIENT,
                     "Cannot connect to the server %s - ErrorCode: %s\n",
                     serverUrl, UA_StatusCode_name(status));

        // Delete the client
        UA_Client_delete(client);

        // Exit main thread
        return EXIT_FAILURE;
    }

    UA_LOG_INFO(UA_Log_Stdout, UA_LOGCATEGORY_CLIENT,
                "Connectted to server: %s\n", serverUrl);

    // Read the certificate:
    CertParser cert{
        "/home/vanbu/KeyAndCertificate/OpcUA/mldsa_44/certificate.der"};
    MLDSA<ParamSet_44> sigHndl;

    /* Temporary hash value */
    std::array<uint8_t, 128> msgHashing;
    std::array<uint8_t, ParamSet_44::CRYPTO_PUBLICKEYBYTES> publicKey;

    // Certificate validation failture -> not allowing server to run
    if (false == cert.certIsValid()) {
        running = false;
    } else {
        // Initialze hash value to zero
        msgHashing.fill(0);

        // Copy public key to the array
        for (size_t i = 0; i < cert.publicKey.size(); i++) {
            publicKey.at(i) = cert.publicKey.at(i);
        }
    }

    keccak_state state;

    while (running) {
        SensorData_t data = OpcUA_Client_ReadData(client);

        std::span<uint8_t> dataIn(
            reinterpret_cast<uint8_t *>(data.rawDataString.data()),
            data.rawDataString.size());

        shake128_init(&state);

        // shake absorb state
        shake128_absorb(&state, dataIn.data(), dataIn.size());

        // finalize the shake
        shake128_finalize(&state);

        // Get the value of the shake128 function
        shake128_squeeze(msgHashing.data(), 128, &state);

        int sigVerifyResult = sigHndl.Verify(
            data.signature.data(), data.signature.size(),  // signature
            msgHashing.data(), msgHashing.size(),          // message
            nullptr, 0,                                    // no context needed
            publicKey                                      // pubkey
        );

        std::cout << "Sensor value: " << data.rawDataString << std::endl;
        std::cout << "Signature validity: ";

        if (0 == sigVerifyResult) {
            std::cout
                << "\033[1;32m";  // Color print (only in UNIX) -> BOLD + CYAN
            std::cout << "SIGNATURE VALID";
            std::cout << "\033[0m";  // back to nornal Text
            std::cout << std::endl;
        } else {
            std::cout
                << "\033[1;31m";  // Color print (only in UNIX) -> BOLD + RED
            std::cout << "SIGNATURE INVALID";
            std::cout << "\033[0m";  // back to normal tex
            std::cout << std::endl;
        }

        std::cout << "\n\n" << std::endl;

        std::this_thread::sleep_for(4s);
    }

    UA_Client_disconnect(client);
    UA_Client_delete(client);

    return EXIT_SUCCESS;
}