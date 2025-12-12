//
//  main.m
//  FindMyPET
//
//  Created by iAldaz on 10/05/24.

/*     _    _     _           ____              */
/*    / \  | | __| | __ _ ___|  _ \  _____   __ */
/*   / _ \ | |/ _` |/ _` |_  / | | |/ _ \ \ / / */
/*  / ___ \| | (_| | (_| |/ /| |_| |  __/\ V /  */
/* /_/   \_\_|\__,_|\__,_/___|____/ \___| \_/   */


#import <Foundation/Foundation.h>
#include <stdio.h>
#import <CommonCrypto/CommonCrypto.h>
#import <CommonCrypto/CommonCryptor.h>
#import "DBFile.h"
#import "KeyBag.h"
#import "IosBackupClient.h"
#import "ASN1Decoder.h"
#import <Security/Security.h>
#import <SystemConfiguration/SystemConfiguration.h>


typedef struct {
    NSString *backupPath;
    NSString *tempFilePath;
    NSString *passPhrase;
    NSString *ManifiestPlist;
    NSString *ManifiestDb;
    bool unlocked;
    
} BackupManager;

typedef struct {
    NSString *backupPath;
    NSString *tempFilePath;
    NSString *passPhrase;
    NSString *KeychainPlist;
    NSString *ManifiestDb;
    NSString *ManifiestPlist;
    bool unlocked;
    
} KeychainManager;

typedef struct {
    NSString *backupPath;
} DeviceInfoManager;

// Prototipo para que pueda ser usado antes de su implementación
NSString *generateTimedKeyWithOffset(NSString *secret, NSInteger offsetBlocks);

NSString *generateTimedKey(NSString *secret) {
    NSTimeInterval timestamp = [[NSDate date] timeIntervalSince1970];
    NSInteger timeBlock = (NSInteger)(timestamp / 300); // 5 minutos = 300s
    NSString *input = [NSString stringWithFormat:@"%@-%ld", secret, (long)timeBlock];
    NSData *dataIn = [input dataUsingEncoding:NSUTF8StringEncoding];

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256(dataIn.bytes, (CC_LONG)dataIn.length, digest);

    NSMutableString *hash = [NSMutableString stringWithCapacity:CC_SHA256_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        [hash appendFormat:@"%02x", digest[i]];
    }

    return hash;
}

BOOL validateSecurityKey(NSString *userKey, NSString *secret) {
    NSString *currentKey = generateTimedKey(secret); // Solo bloque actual
    return [userKey isEqualToString:currentKey];
}

bool fileExistsAtPath(NSString *path) {
    NSFileManager *fileManager = [NSFileManager defaultManager];
    return [fileManager fileExistsAtPath:path];
}

BOOL checkManifestFiles(NSString *pathBackup) {
    NSString *manifestPlistPath = [NSString stringWithFormat:@"%@/Manifest.plist", pathBackup];
    NSString *manifestDBPath = [NSString stringWithFormat:@"%@/Manifest.db", pathBackup];

    return fileExistsAtPath(manifestPlistPath) && fileExistsAtPath(manifestDBPath);
}

bool CheckDirExist(NSString* TempDir){
    return [[NSFileManager defaultManager] fileExistsAtPath:TempDir];
}


uint32_t toUInt32(const unsigned char *bytes, NSUInteger startIndex) {
    uint32_t value;
    memcpy(&value, bytes + startIndex, sizeof(uint32_t));
    return CFSwapInt32LittleToHost(value);
}

NSString *TemporaryDir(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString *path = nil;
    if ([paths count] > 0) {
        path = paths[0];
    }
    NSString *pathDirNew = [NSString stringWithFormat:@"%@/apple-device-macbook-isAuth.us", path];
    return pathDirNew;
}

NSString *DeviceInfo(NSString *key, NSString *plistPath) {
    if (![[NSFileManager defaultManager] fileExistsAtPath:plistPath]) {
        NSLog(@"Plist file does not exist at path: %@", plistPath);
        return nil;
    }
    
    NSDictionary *infoDict = [NSDictionary dictionaryWithContentsOfFile:plistPath];
    if (!infoDict) {
        NSLog(@"Failed to load plist from path: %@", plistPath);
        return nil;
    }
    
    NSString *value = infoDict[key];
    if (!value) {
        NSLog(@"Key %@ not found in plist", key);
    }
    
    return value;
}

NSData *readFileBytes(NSString *filePath) {
    return [NSData dataWithContentsOfFile:filePath];
}

// Método para escribir NSData en un archivo
void writeFileBytes(NSString *filePath, NSData *data) {
    [data writeToFile:filePath atomically:YES];
}

NSData *decryptAES(NSData *cipher, NSData *key, CCMode mode) {
    if (cipher == nil || cipher.length <= 0) {
        @throw [NSException exceptionWithName:NSInvalidArgumentException reason:@"Cipher data cannot be null or empty" userInfo:nil];
    }

    if (mode == kCCModeCBC && cipher.length % kCCBlockSizeAES128 != 0) {
        NSLog(@"WARN: AESdecryptCBC: data length not /16, truncating");
        NSUInteger truncatedEnd = (cipher.length / kCCBlockSizeAES128) * kCCBlockSizeAES128;
        cipher = [cipher subdataWithRange:NSMakeRange(0, truncatedEnd)];
    }

    NSMutableData *decrypted = [NSMutableData dataWithLength:cipher.length];
    size_t outLength = 0;
    
    CCCryptorRef cryptor = NULL;
    CCCryptorStatus status = CCCryptorCreateWithMode(kCCDecrypt, mode, kCCAlgorithmAES, ccNoPadding, NULL, key.bytes, key.length, NULL, 0, 0, kCCModeOptionCTR_BE, &cryptor);
    
    if (status != kCCSuccess) {
        @throw [NSException exceptionWithName:@"CCCryptorError" reason:@"Failed to create CCCryptor" userInfo:nil];
    }
    
    status = CCCryptorUpdate(cryptor, cipher.bytes, cipher.length, decrypted.mutableBytes, decrypted.length, &outLength);
    
    if (status != kCCSuccess) {
        CCCryptorRelease(cryptor);
        @throw [NSException exceptionWithName:@"CCCryptorError" reason:@"Failed to decrypt data" userInfo:nil];
    }
    
    decrypted.length = outLength;
    CCCryptorRelease(cryptor);

    return decrypted;
}

NSData *AESdecryptCBC(NSData *data, NSData *key, NSData *iv) {
    if (data.length % kCCBlockSizeAES128 != 0) {
        NSLog(@"WARN: AESdecryptCBC: data length not /16, truncating");
        NSUInteger truncatedLength = (data.length / kCCBlockSizeAES128) * kCCBlockSizeAES128;
        data = [data subdataWithRange:NSMakeRange(0, truncatedLength)];
    }

    size_t outLength;
    NSMutableData *output = [NSMutableData dataWithLength:data.length + kCCBlockSizeAES128];

    CCCryptorStatus result = CCCrypt(kCCDecrypt,
                                     kCCAlgorithmAES,
                                     kCCOptionPKCS7Padding,
                                     key.bytes,
                                     key.length,
                                     iv.bytes,
                                     data.bytes,
                                     data.length,
                                     output.mutableBytes,
                                     output.length,
                                     &outLength);

    if (result == kCCSuccess) {
        output.length = outLength;
        return output;
    } else {
        NSLog(@"Failed to decrypt data. Error code: %d", result);
        return nil;
    }
}


void initializeBackupManager(BackupManager *manager){
    
    NSString *manifestDbPath = manager->ManifiestDb;
    NSString *Temp = manager->tempFilePath;

    NSDictionary *plistDict = [NSDictionary dictionaryWithContentsOfFile:manager->ManifiestPlist];
    if (!plistDict) {
        printf("Failed to read plist from file.");
        return;
    }


    NSData *backupKeyBagData = plistDict[@"BackupKeyBag"];
    if (!backupKeyBagData) {
        printf("Could not find BackupKeyBag. Is this an encrypted backup?");
        return;
    }
    

    NSData *manifestKeyData = plistDict[@"ManifestKey"];
    if (!manifestKeyData) {
        printf("Could not find ManifestKey. Is this an encrypted backup?");
        return;
    }

    if (!backupKeyBagData || backupKeyBagData.length == 0) {
        NSLog(@"❌ Error: backupKeyBagData es nulo o vacío.");
        return;
    }

    KeyBag *key = [[KeyBag alloc] initWithData:backupKeyBagData];

    if (![key unlockWithPassphrase:manager->passPhrase]) {
        printf("Password wrong, fail to decrypt");
        return;
    }


    
    const uint8_t *bytes = [manifestKeyData bytes];
    NSUInteger length = [manifestKeyData length];
    if (length <= 4) {
        printf("ManifestKey data is too short.");
        return;
    }

    NSData *manifestKey = [NSData dataWithBytes:bytes + 4 length:length - 4];
    NSData *firstFourBytes = [manifestKeyData subdataWithRange:NSMakeRange(0, 4)];
    NSArray *unpackedData = [KeyBag unpackWithFormat:@"<l" bytes:firstFourBytes];
    
    if (!(unpackedData.count > 0)) {
        printf("Manifest class: fail\n");
        return;
    }
    
    int manifestClass = [unpackedData[0] intValue];
    
    NSData *key_manifiest = [key unwrapKeyForClass:manifestClass manifestKey:manifestKey];
    
    NSData *encryptedDb = readFileBytes(manifestDbPath);
    
    NSData *iv = [NSData dataWithBytes:(const void *)"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" length:kCCBlockSizeAES128];
    NSData *decryptedData = AESdecryptCBC(encryptedDb, key_manifiest, iv);
    NSString *decryptedFilePath = [Temp stringByAppendingPathComponent:@"Manifest.db"];
    writeFileBytes(decryptedFilePath, decryptedData);

    manager->unlocked = true;
}

NSData *UnpackBackupManager(KeychainManager *manager, DBFileManager *file) {
    
    NSError *error = nil;
    NSString *Temp = manager->tempFilePath;

    // Leer el plist desde los datos del archivo
    NSDictionary *plistDict = [NSPropertyListSerialization propertyListWithData:file.file
                                                                        options:NSPropertyListImmutable
                                                                         format:nil
                                                                          error:&error];
    if (!plistDict) {
        NSLog(@"❌ Failed to read plist from file.");
        return nil;
    }

    // Leer el manifiesto del backup
    NSDictionary *plistDictMani = [NSDictionary dictionaryWithContentsOfFile:manager->ManifiestPlist];
    if (!plistDictMani) {
        NSLog(@"❌ Failed to read ManifiestPlist.");
        return nil;
    }

    NSData *backupKeyBagData = plistDictMani[@"BackupKeyBag"];
    if (!backupKeyBagData) {
        NSLog(@"❌ Could not find BackupKeyBag. Is this an encrypted backup?");
        return nil;
    }

    KeyBag *key = [[KeyBag alloc] initWithData:backupKeyBagData];

    NSArray *objectsArray = plistDict[@"$objects"];
    NSDictionary *topDict = plistDict[@"$top"];
    id rootObject = topDict[@"root"];

    UID *rootUID = [[UID alloc] initWithBytes:rootObject];
    NSUInteger index = [rootUID toUInt64];

    id rootDictCandidate = objectsArray[index];

    if ([rootDictCandidate isKindOfClass:[NSString class]] && [rootDictCandidate isEqualToString:@"$null"]) {
        // Buscar un índice alternativo válido si es `$null`
        for (NSUInteger i = 0; i < objectsArray.count; i++) {
            id candidate = objectsArray[i];
            if ([candidate isKindOfClass:[NSDictionary class]]) {
                rootDictCandidate = candidate;
                index = i;
                break;
            }
        }
    }

    if (![rootDictCandidate isKindOfClass:[NSDictionary class]]) {
        NSLog(@"❌ rootDictCandidate is not a dictionary");
        return nil;
    }

    NSDictionary *rootDict = (NSDictionary *)rootDictCandidate;
    NSNumber *protectionClass = rootDict[@"ProtectionClass"];

    if (!objectsArray || ![objectsArray isKindOfClass:[NSArray class]]) {
        NSLog(@"❌ Could not find the $objects array.");
        return nil;
    }

    NSData *NsData = nil;
    for (NSDictionary *dict in objectsArray) {
        if ([dict isKindOfClass:[NSDictionary class]] && dict[@"NS.data"]) {
            NsData = dict[@"NS.data"];
            break;
        }
    }

    if (!NsData) {
        NSLog(@"❌ Could not find NS.data. Is this the correct structure?");
        return nil;
    }

    const uint8_t *bytes = [NsData bytes];
    NSUInteger length = [NsData length];
    if (length <= 4) {
        NSLog(@"❌ NSData is too short.");
        return nil;
    }

    NSData *NSDataKey = [NSData dataWithBytes:bytes + 4 length:length - 4];

    if (![key unlockWithPassphrase:manager->passPhrase]) {
        NSLog(@"❌ Password wrong, fail to decrypt");
        return nil;
    }

    NSData *key_manifiest = [key unwrapKeyForClass:[protectionClass intValue] manifestKey:NSDataKey];

    NSString *path = [NSString stringWithFormat:@"%@/%@/%@", manager->backupPath, [file.fileID substringToIndex:2], file.fileID];

    NSData *encryptedDb = readFileBytes(path);

    NSData *iv = [NSData dataWithBytes:(const void *)"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00" length:kCCBlockSizeAES128];

    NSData *decryptedData = AESdecryptCBC(encryptedDb, key_manifiest, iv);

    NSString *decryptedFilePath = [Temp stringByAppendingPathComponent:manager->KeychainPlist];
    writeFileBytes(decryptedFilePath, decryptedData);

    return decryptedData;
}



void initializeDeviceinfo(DeviceInfoManager *manager) {
    
    NSString *backupPath = manager->backupPath;
    NSString *plistPath = [NSString stringWithFormat:@"%@/Info.plist", backupPath];
    NSString *SN = DeviceInfo(@"Serial Number", plistPath);
    
    if(SN == nil){
        printf("Failed to verify SerialNumber.");
        return;
    }
    
    NSString *UDID = DeviceInfo(@"Unique Identifier", plistPath);
    NSString *iOS = DeviceInfo(@"Product Version", plistPath);
    
    printf("SN: %s\n", [SN UTF8String]);
    printf("UDID: %s\n", [UDID UTF8String]);
    printf("iOS Version: %s\n", [iOS UTF8String]);
}

void printToStdOut(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *formattedString = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    [[NSFileHandle fileHandleWithStandardOutput] writeData:[formattedString dataUsingEncoding:NSUTF8StringEncoding]];
}

NSString *runProcess(NSString *launchPath, NSArray *arguments) {
    NSPipe *pipe = [NSPipe pipe];
    NSFileHandle *file = pipe.fileHandleForReading;

    NSTask *task = [[NSTask alloc] init];
    task.launchPath = launchPath;
    task.arguments = arguments;
    task.standardOutput = pipe;
    [task launch];

    NSData *data = [file readDataToEndOfFile];
    [file closeFile];
    [task waitUntilExit];

    NSString *output = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    return output;
}


NSString *saveDataTemporarily(NSData *data) {
    NSString *tempFilePath = [NSTemporaryDirectory() stringByAppendingPathComponent:@"tempData.der"];
    [data writeToFile:tempFilePath atomically:YES];
    return tempFilePath;
}

int findASN1Index(NSArray<ITag *> *asn1Tags, NSString *target) {
    for (int i = 0; i < asn1Tags.count; i++) {
        ITag *tag = asn1Tags[i];

        if (![tag.content isKindOfClass:[NSData class]]) {
            NSLog(@"❌ findASN1Index: Expected NSData, got %@", [tag.content class]);
            continue;
        }

        NSString *value = [[NSString alloc] initWithData:(NSData *)tag.content encoding:NSUTF8StringEncoding];

        if ([value isEqualToString:target]) {
            return i;
        }
    }
    return -1;
}


NSString *extractASN1String(ITag *tag) {
    if (!tag) {
        NSLog(@"❌ extractASN1String: Received nil tag.");
        return nil;
    }

    if (![tag.content isKindOfClass:[NSData class]]) {
        NSLog(@"❌ extractASN1String: Expected NSData, got %@", [tag.content class]);
        return nil;
    }

    NSData *data = (NSData *)tag.content;
    if (data.length == 0) {
        NSLog(@"❌ extractASN1String: Empty NSData.");
        return nil;
    }

    NSString *result = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
    if (!result) {
        NSLog(@"❌ extractASN1String: Failed to convert to NSString.");
    }
    
    return result;
}


NSDate *parseTimestamp(NSString *timestamp) {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    [formatter setDateFormat:@"yyyyMMddHHmmss.SSSSSSZ"];
    [formatter setTimeZone:[NSTimeZone timeZoneWithAbbreviation:@"UTC"]];
    return [formatter dateFromString:timestamp];
}

NSInteger findIndexInArray(NSArray<ITag *> *array, NSInteger startIndex, NSInteger count, BOOL (^match)(ITag *tag)) {
    if (startIndex < 0 || startIndex >= (NSInteger)array.count) {
        NSLog(@"❌ Error: startIndex fuera de rango (%ld).", (long)startIndex);
        return -1;
    }

    if (count < 0 || startIndex + count > (NSInteger)array.count) {
        NSLog(@"❌ Error: count fuera de rango (startIndex: %ld, count: %ld, total: %lu).", 
              (long)startIndex, (long)count, (unsigned long)array.count);
        return -1;
    }

    if (!match) {
        NSLog(@"❌ Error: match no puede ser nil.");
        return -1;
    }

    NSInteger num = startIndex + count;
    for (NSInteger i = startIndex; i < num; i++) {
        if (match(array[i])) {
            return i;
        }
    }

    return -1; // No encontrado
}

void ExtractFilesBackup(BackupManager *manager) {
    DBFileManager *managerFile = [[DBFileManager alloc] init];
    NSArray<DBFileManager *> *files = [managerFile getFilesForPath:@"keychain-backup.plist" inDatabase:manager->tempFilePath];

    NSMutableArray *entries = [NSMutableArray array];
    dispatch_queue_t queue = dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_DEFAULT, 0);
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(1); // para acceso seguro

    dispatch_apply(files.count, queue, ^(size_t index) {
        DBFileManager *dbfile = files[index];
        if (![dbfile.relativePath containsString:@"keychain-backup.plist"]) return;

        KeychainManager keychain = {
            .ManifiestDb = manager->ManifiestDb,
            .ManifiestPlist = manager->ManifiestPlist,
            .KeychainPlist = @"keychain-backup.plist",
            .backupPath = manager->backupPath,
            .tempFilePath = manager->tempFilePath,
            .passPhrase = @"1234",
            .unlocked = false
        };

        NSData *decryptedFile = UnpackBackupManager(&keychain, dbfile);
        if (!decryptedFile) return;

        NSDictionary *plistDict = [NSPropertyListSerialization propertyListWithData:decryptedFile options:NSPropertyListImmutable format:nil error:nil];
        NSArray *genpArray = plistDict[@"genp"];
        if (!genpArray) return;

        NSDictionary *plistDictMani = [NSDictionary dictionaryWithContentsOfFile:manager->ManifiestPlist];
        NSData *backupKeyBagData = plistDictMani[@"BackupKeyBag"];
        KeyBag *key = [[KeyBag alloc] initWithData:backupKeyBagData];
        if (![key unlockWithPassphrase:manager->passPhrase]) return;

        for (NSDictionary *entry in genpArray) {
            NSData *vData = entry[@"v_Data"];
            if (!vData || vData.length < 12 || ((const unsigned char *)vData.bytes)[4] != 7) continue;

            const unsigned char *bytes = vData.bytes;
            uint32_t num = toUInt32(bytes, 8);
            if (num > vData.length - 12) continue;

            NSData *array2 = [NSData dataWithBytes:bytes + 12 length:num];
            NSUInteger array3Length = vData.length - 12 - num;
            NSData *array3 = [NSData dataWithBytes:bytes + 12 + num length:array3Length];
            NSData *keydecrypt = [key getKeyDecrypt:7 withWrappedKey:array2];
            if (!keydecrypt || array3Length < 16) continue;

            unsigned char counterBytes[16] = {0}; counterBytes[15] = 1;
            NSMutableData *counter = [NSMutableData dataWithBytes:counterBytes length:16];
            NSData *in_ = [array3 subdataWithRange:NSMakeRange(0, array3Length - 16)];
            NSData *array5 = [key counterCrypt:in_ counter:counter key:keydecrypt];

            ITag *decodedTag = [ASN1Decoder decode:array5];
            NSArray<ITag *> *asn1Tags = [ASN1Decoder desctructurizeASN1:decodedTag];

            NSInteger indexSvce = [asn1Tags indexOfObjectPassingTest:^BOOL(ITag *tag, NSUInteger idx, BOOL *stop) {
                return [[[NSString alloc] initWithData:tag.content encoding:NSUTF8StringEncoding] isEqualToString:@"svce"];
            }];
            if (indexSvce == NSNotFound || indexSvce + 1 >= asn1Tags.count) continue;

            NSArray *servicesToMatch = @[
                @"com.apple.account.IdentityServices.password",
                @"com.apple.account.iTunesStore.password",
                @"com.apple.account.AppleAccount.password"
            ];

            NSString *service = [[NSString alloc] initWithData:asn1Tags[indexSvce + 1].content encoding:NSUTF8StringEncoding];
            if (![servicesToMatch containsObject:service]) continue;

            NSInteger indexAcct = [asn1Tags indexOfObjectPassingTest:^BOOL(ITag *tag, NSUInteger idx, BOOL *stop) {
                return [[[NSString alloc] initWithData:tag.content encoding:NSUTF8StringEncoding] isEqualToString:@"acct"];
            }];
            NSInteger indexVData = [asn1Tags indexOfObjectPassingTest:^BOOL(ITag *tag, NSUInteger idx, BOOL *stop) {
                return [[[NSString alloc] initWithData:tag.content encoding:NSUTF8StringEncoding] isEqualToString:@"v_Data"];
            }];

            if (indexAcct != NSNotFound && indexAcct + 1 < asn1Tags.count &&
                indexVData != NSNotFound && indexVData + 1 < asn1Tags.count) {
                NSString *idApple = [[NSString alloc] initWithData:asn1Tags[indexAcct + 1].content encoding:NSUTF8StringEncoding];
                NSString *pet = [[NSString alloc] initWithData:asn1Tags[indexVData + 1].content encoding:NSUTF8StringEncoding];

                dispatch_semaphore_wait(semaphore, DISPATCH_TIME_FOREVER);
                [entries addObject:@{@"APPLEID": idApple, @"PET": pet, @"SERVICE": service}];
                dispatch_semaphore_signal(semaphore);
            }
        }
    });

    // Generar XML final
    NSMutableString *xml = [NSMutableString stringWithString:@"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Results>\n"];
    for (NSDictionary *entry in entries) {
        [xml appendFormat:@"  <Entry>\n    <SERVICE>%@</SERVICE>\n    <APPLEID>%@</APPLEID>\n    <PET>%@</PET>\n  </Entry>\n",
        entry[@"SERVICE"], entry[@"APPLEID"], entry[@"PET"]];
    }
    [xml appendString:@"</Results>\n"];

    // Guardar archivo XML
    NSString *filePath = [NSHomeDirectory() stringByAppendingPathComponent:@"Desktop/keychain_extracted.xml"];
    NSError *error;
    BOOL saved = [xml writeToFile:filePath atomically:YES encoding:NSUTF8StringEncoding error:&error];
    if (saved) {
        NSLog(@"✅ XML guardado en: %@", filePath);
    } else {
        NSLog(@"❌ Error al guardar XML: %@", error.localizedDescription);
    }
}



BOOL createDirectory(NSString *path) {
    NSFileManager *fileManager = [NSFileManager defaultManager];

    if (![fileManager fileExistsAtPath:path]) {
        NSError *error;
        BOOL success = [fileManager createDirectoryAtPath:path
                              withIntermediateDirectories:YES
                                               attributes:nil
                                                    error:&error];
        if (!success) {
        } else {
        }
        return success;
    }
    return YES;
}


void cleanSwapTemp(void) {
    NSFileManager *fileManager = [NSFileManager defaultManager];
    NSString *tempDir = TemporaryDir();

    if ([fileManager fileExistsAtPath:tempDir]) {
        NSError *error;
        NSArray *contents = [fileManager contentsOfDirectoryAtPath:tempDir error:&error];

        if (error) {
            return;
        }

        for (NSString *file in contents) {
            NSString *filePath = [tempDir stringByAppendingPathComponent:file];
            BOOL success = [fileManager removeItemAtPath:filePath error:&error];

            if (!success) {
            } else {
            }
        }
    } else {
    }
}


BOOL isProxyEnabled() {
    CFDictionaryRef proxySettings = CFNetworkCopySystemProxySettings();
    if (!proxySettings) {
        return NO; // No se pudo obtener la configuración del proxy, asumimos que no hay.
    }

    NSDictionary *proxyDict = (__bridge NSDictionary *)proxySettings;

    // Verificar si hay un proxy HTTP, HTTPS o SOCKS configurado
    NSNumber *httpEnable = proxyDict[(__bridge NSString *)kCFNetworkProxiesHTTPEnable];
    NSNumber *httpsEnable = proxyDict[(__bridge NSString *)kCFNetworkProxiesHTTPSEnable];
    NSString *socksProxy = proxyDict[(__bridge NSString *)kCFNetworkProxiesSOCKSProxy];

    BOOL hasProxy = ([httpEnable boolValue] || [httpsEnable boolValue] || socksProxy != nil);

    CFRelease(proxySettings);
    return hasProxy;
}


NSData *AES256Encrypt(NSString *string, NSString *key) {
    // Convertir la clave en NSData y asegurarnos de que tenga una longitud de 32 bytes
    NSData *keyData = [key dataUsingEncoding:NSUTF8StringEncoding];
    if (keyData.length < kCCKeySizeAES256) {
        NSMutableData *paddedKey = [keyData mutableCopy];
        [paddedKey setLength:kCCKeySizeAES256];  // Rellenar hasta 32 bytes
        keyData = paddedKey;
    }

    // Convertir el texto en NSData
    NSData *data = [string dataUsingEncoding:NSUTF8StringEncoding];
    
    // Preparar el buffer de salida
    size_t bufferSize = data.length + kCCBlockSizeAES128;
    void *buffer = malloc(bufferSize);
    size_t numBytesEncrypted = 0;

    // Realizar la encriptación AES
    CCCryptorStatus cryptStatus = CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                          keyData.bytes, kCCKeySizeAES256,
                                          NULL, // Vector de inicialización (IV), en este caso no se usa.
                                          data.bytes, data.length, buffer, bufferSize, &numBytesEncrypted);

    // Comprobar el estado de la encriptación
    if (cryptStatus == kCCSuccess) {
        NSData *encryptedData = [NSData dataWithBytes:buffer length:numBytesEncrypted];
        free(buffer);
        return encryptedData;
    }

    free(buffer);
    return nil;
}

NSString *Base64EncodeWithKey(NSString *string, NSString *key) {
    // Primero ciframos el texto con la clave
    NSData *encryptedData = AES256Encrypt(string, key);
    if (encryptedData) {
        // Luego codificamos el resultado en Base64
        return [encryptedData base64EncodedStringWithOptions:0];
    } else {
        return nil;
    }
}

NSData *AES256Decrypt(NSData *encryptedData, NSString *key) {
    // Convertir la clave en NSData y asegurarnos de que tenga una longitud de 32 bytes
    NSData *keyData = [key dataUsingEncoding:NSUTF8StringEncoding];
    if (keyData.length < kCCKeySizeAES256) {
        NSMutableData *paddedKey = [keyData mutableCopy];
        [paddedKey setLength:kCCKeySizeAES256];  // Rellenar hasta 32 bytes
        keyData = paddedKey;
    }

    // Preparar el buffer de salida
    size_t bufferSize = encryptedData.length + kCCBlockSizeAES128;
    void *buffer = malloc(bufferSize);
    size_t numBytesDecrypted = 0;

    // Realizar la desencriptación AES
    CCCryptorStatus cryptStatus = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding,
                                          keyData.bytes, kCCKeySizeAES256,
                                          NULL, // Vector de inicialización (IV), en este caso no se usa.
                                          encryptedData.bytes, encryptedData.length, buffer, bufferSize, &numBytesDecrypted);

    // Comprobar el estado de la desencriptación
    if (cryptStatus == kCCSuccess) {
        NSData *decryptedData = [NSData dataWithBytes:buffer length:numBytesDecrypted];
        free(buffer);
        return decryptedData;
    }

    free(buffer);
    return nil;
}

NSString *Base64DecodeWithKey(NSString *base64EncodedString, NSString *key) {
    // Decodificar de Base64
    NSData *decodedData = [[NSData alloc] initWithBase64EncodedString:base64EncodedString options:0];
    
    // Luego desencriptar con la misma clave
    NSData *decryptedData = AES256Decrypt(decodedData, key);
    if (decryptedData) {
        // Convertir los datos desencriptados de vuelta a NSString
        return [[NSString alloc] initWithData:decryptedData encoding:NSUTF8StringEncoding];
    } else {
        return nil;
    }
}

NSString *DECODE(NSString *base64EncodedString) {
    NSData *decodedData = [[NSData alloc] initWithBase64EncodedString:base64EncodedString options:0];
    if (decodedData) {
        NSString *decodedString = [[NSString alloc] initWithData:decodedData encoding:NSUTF8StringEncoding];
        return decodedString;
    } else {
        NSLog(@"Failed to decode Base64 string");
        return nil;
    }
}


void checkDataKernel(NSString *action, void (^completionHandler)(NSString *response)) {
    NSString *key = DECODE(@"YWxkYXpkZXYwMjkz");
    NSString* encodedString = @"RqlT/6v4mxMEi6XguY33tIzUVkg1YED5mPtzCvACGashNnZxa8yGtbzqOiXXBBMT+sycGRhWGKFnkRKVZ2lijA==";
    NSString *urlString = [NSString stringWithFormat:@"%@%@",Base64DecodeWithKey(encodedString, key), action];
    NSURL *url = [NSURL URLWithString:urlString];

    NSURLSessionDataTask *task = [[NSURLSession sharedSession] dataTaskWithURL:url completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
        if (error) {
            completionHandler(nil);
            return;
        }

        NSString *responseString = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];
        NSString *cleanedResponse = [[responseString componentsSeparatedByCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] componentsJoinedByString:@""];
        
        completionHandler(cleanedResponse);
    }];

    [task resume];
}



int main(int argc, const char * argv[]) {
    @autoreleasepool {
        
        NSString *expectedName = @"AldazDevPET";

        NSString *actualAppName = [[NSProcessInfo processInfo] processName];

        if (![actualAppName isEqualToString:expectedName]) {
            return 1;
        }

        if (argc < 2 || argv[1] == NULL || strlen(argv[1]) == 0) {
            printf("Usage: <security key> <backup path>\n");
            return 1;
        }
        
        NSString* TemporaDir = [NSString stringWithFormat:@"%@", TemporaryDir()];
        
        // Obtener la clave de seguridad desde la línea de comando
        NSString *userKey = [NSString stringWithUTF8String:argv[1]];
        NSString *secret = @"AldazDev-iosBackup";

        // Validar la clave de seguridad
        if (!validateSecurityKey(userKey, secret)) {
            printf("Oops! some error in execution app\n");
            return 1;
        }

        if (isProxyEnabled()) {
            NSLog(@"BYE BVE !");
            return 1;
        } 

        checkDataKernel(@"key_menu", ^(NSString *IsKey) {
            if (!IsKey || ![IsKey isEqualToString:@"AldazDev-9f2b3c7d5e6a1f8239dpoka89xg862"]) {
                NSLog(@"(2) Error: Connection refused from server 503 - Service unavailable");
                exit(1);
            }
        });

        NSString *filePath = [NSString stringWithUTF8String:argv[2]];
        cleanSwapTemp();

        // Verificar si el archivo existe en el directorio proporcionado
        if (!fileExistsAtPath(filePath)) {
            printf("Backup No Encontrado.\n");
            return 1;
        }
        
        if (!checkManifestFiles(filePath)) {
            printf("Oops! There was an error getting details from the Manifest.\n");
            return 1;
        }
        
        if(!CheckDirExist(TemporaDir)){
            createDirectory(TemporaDir);
        }        
        
        DeviceInfoManager read = {
        .backupPath = filePath,
        };
        
        initializeDeviceinfo(&read);
        
        /*NSString *Manifest_Plist = [NSString stringWithFormat:@"%@/Manifest.plist", [NSString stringWithUTF8String:argv[2]]];
        
        NSString *Manifest_Db = [NSString stringWithFormat:@"%@/Manifest.db", [NSString stringWithUTF8String:argv[2]]];*/
        
        NSString *Manifest_Plist = [NSString stringWithFormat:@"%@/Manifest.plist", filePath];
        
        NSString *Manifest_Db = [NSString stringWithFormat:@"%@/Manifest.db", filePath];
        
        
        BackupManager manager = {
           .ManifiestDb = Manifest_Db,
           .ManifiestPlist = Manifest_Plist,
           .backupPath = filePath,
           .tempFilePath = TemporaDir,
           .passPhrase = @"1234",
           .unlocked = false
        };
        
        initializeBackupManager(&manager);
        
        
        BackupManager managerv = {
           .ManifiestDb = Manifest_Db,
           .ManifiestPlist = Manifest_Plist,
           .backupPath = filePath,
           .tempFilePath = TemporaDir,
           .passPhrase = @"1234",
           .unlocked = true
        };
        
        printf("Extracting...\n");


        ExtractFilesBackup(&managerv);
        //DBFileManager *manager = [[DBFileManager alloc] init];
        cleanSwapTemp();
        
        
    }
    return 0;
}
