//
//  KeyBag.m
//  FindMyPET
//
//  Created by iAldaz on 10/05/24.
//
/*     _    _     _           ____              */
/*    / \  | | __| | __ _ ___|  _ \  _____   __ */
/*   / _ \ | |/ _` |/ _` |_  / | | |/ _ \ \ / / */
/*  / ___ \| | (_| | (_| |/ /| |_| |  __/\ V /  */
/* /_/   \_\_|\__,_|\__,_/___|____/ \___| \_/   */

#import "KeyBag.h"
#import <CommonCrypto/CommonCrypto.h>
#import "ClassKey.h"

@implementation KeyBag

- (instancetype)initWithData:(NSData *)data {
    self = [super init];
      if (self) {
          _attr = [NSMutableDictionary dictionary];
          _classKeys = [NSMutableDictionary dictionary];
          [self parseKeyBag:data];
      }
    return self;
}

- (NSData *)unwrapKeyForClass:(int)manifestClass manifestKey:(NSData *)manifestKey {
    
    ClassKey *classKey = self.classKeys[@(manifestClass)];
    if (classKey.key == nil) {
        @throw [NSException exceptionWithName:@"KeyNotFoundException" reason:@"Key not found, did you provide the correct pass phrase?" userInfo:nil];
    }
    if (manifestKey.length != 0x28) {
        @throw [NSException exceptionWithName:@"InvalidKeyLengthException" reason:@"Invalid key length" userInfo:nil];
    }
    return [self AESUnwrapWithKey:classKey.key wrappedKey:manifestKey];
}


- (BOOL)unlockWithPassphrase:(NSString *)passPhrase {
    NSData *derivedKey = [self deriveKeyFromPassphrase:passPhrase salt:self.attr[@"DPSL"] iterations:[self getIntFromData:self.attr[@"DPIC"]] length:32];
    NSData *passphraseKey = [self deriveKeyFromPassphrase:derivedKey salt:self.attr[@"SALT"] iterations:[self getIntFromData:self.attr[@"ITER"]] length:32];
    
    for (NSNumber *key in self.classKeys) {
        ClassKey *classKey = self.classKeys[key];
        if (classKey.WPKY == nil) {
            continue;
        }
        if (classKey.WRAP == 2) {
            NSData *k = [self AESUnwrapWithKey:passphraseKey wrappedKey:classKey.WPKY];
            if (k == nil) {
                return NO;
            }
            classKey.key = k;
        }
    }
    return YES;
}

- (NSData *)deriveKeyFromPassphrase:(id)passPhrase salt:(NSData *)salt iterations:(int)iterations length:(size_t)length {
    NSMutableData *derivedKey = [NSMutableData dataWithLength:length];
    if ([passPhrase isKindOfClass:[NSString class]]) {
        NSData *passData = [passPhrase dataUsingEncoding:NSUTF8StringEncoding];
        CCKeyDerivationPBKDF(kCCPBKDF2, passData.bytes, passData.length, salt.bytes, salt.length, kCCPRFHmacAlgSHA256, iterations, derivedKey.mutableBytes, derivedKey.length);
    } else if ([passPhrase isKindOfClass:[NSData class]]) {
        NSData *passData = passPhrase;
        CCKeyDerivationPBKDF(kCCPBKDF2, passData.bytes, passData.length, salt.bytes, salt.length, kCCPRFHmacAlgSHA1, iterations, derivedKey.mutableBytes, derivedKey.length);
    }
    return derivedKey;
}

- (NSData *)AESUnwrapWithKey:(NSData *)kek wrappedKey:(NSData *)wrapped {
    
    NSMutableArray<NSNumber *> *C = [NSMutableArray array];
    for (int i = 0; i < wrapped.length / 8; i++) {
        NSData *segment = [wrapped subdataWithRange:NSMakeRange(i * 8, 8)];
        uint64_t unpacked = [self unpack64Bit:segment];
        [C addObject:@(unpacked)];
    }
    
    int n = (int)C.count - 1;
    NSMutableArray<NSNumber *> *r = [NSMutableArray arrayWithCapacity:n + 1];
    [r addObject:C[0]];
    for (int i = 1; i <= n; i++) {
        [r addObject:C[i]];
    }    
    for (int j = 5; j >= 0; j--) {
        for (int i = n; i >= 1; i--) {
            NSMutableData *block = [NSMutableData data];
            uint64_t A = r[0].unsignedLongLongValue ^ (uint64_t)(n * j + i);
            [block appendData:[self pack64Bit:A]];
            [block appendData:[self pack64Bit:r[i].unsignedLongLongValue]];
                        
            NSData *decryptedBlock = [self decryptAES:block key:kek];
            if (!decryptedBlock || decryptedBlock.length < 16) {
                NSLog(@"❌ Error en AES decrypt, bloque demasiado corto.");
                return nil;
            }

            [r replaceObjectAtIndex:0 withObject:@([self unpack64Bit:[decryptedBlock subdataWithRange:NSMakeRange(0, 8)]])];
            [r replaceObjectAtIndex:i withObject:@([self unpack64Bit:[decryptedBlock subdataWithRange:NSMakeRange(8, 8)]])];
        }
    }
    
    if (r[0].unsignedLongLongValue != 12008468691120727718ULL) { // Ajusta si el valor es distinto en C#
        NSLog(@"❌ Error: Valor de r[0] incorrecto, clave no válida.");
        return nil;
    }

    NSMutableData *result = [NSMutableData data];
    for (int i = 1; i <= n; i++) {
        [result appendData:[self pack64Bit:r[i].unsignedLongLongValue]];
    }
    
    return result;
}

- (NSData *)decryptAES:(NSData *)data key:(NSData *)key {
    size_t outLength;
    NSMutableData *output = [NSMutableData dataWithLength:data.length + kCCBlockSizeAES128];
    CCCryptorStatus result = CCCrypt(kCCDecrypt, kCCAlgorithmAES, kCCOptionECBMode, key.bytes, key.length, nil, data.bytes, data.length, output.mutableBytes, output.length, &outLength);
    if (result == kCCSuccess) {
        output.length = outLength;
    } else {
        return nil;
    }
    return output;
}

- (NSData *)getKeyDecrypt:(NSInteger)manifestClass withWrappedKey:(NSData *)wkey {
    // Obtener la clave correspondiente a manifestClass
    ClassKey *classKey = self.classKeys[@(manifestClass)];
    
    if (classKey.key == nil) {
        NSLog(@"❌ Error: Clave no encontrada para manifestClass %ld", (long)manifestClass);
        @throw [NSException exceptionWithName:@"KeyNotFoundException" reason:@"Key not found, did you provide the correct pass phrase?" userInfo:nil];
    }
    // Desempaquetar la clave utilizando AESUnwrap
    NSData *unwrappedKey = [self AESUnwrapWithKey:classKey.key wrappedKey:wkey];
    
    return unwrappedKey;
}

void XorBytes(unsigned char *outBytes, int outOffset, const unsigned char *inBytes, int inOffset, const unsigned char *mask, int maskLength, int outLength, int inLength) {
    int num = MIN(maskLength, MIN(outLength - outOffset, inLength - inOffset));
    for (int i = 0; i < num; i++) {
        outBytes[outOffset + i] = inBytes[inOffset + i] ^ mask[i];
    }
}

// Método para encriptar usando AES con modo ECB
NSData* encrypt_v(NSData *key, NSData *plaintext) {
    NSMutableData *result = [NSMutableData dataWithLength:kCCBlockSizeAES128];
    
    CCCryptorStatus status = CCCrypt(kCCEncrypt, kCCAlgorithmAES128, kCCOptionECBMode,
                                     [key bytes], kCCKeySizeAES128,
                                     NULL,
                                     [plaintext bytes], [plaintext length],
                                     [result mutableBytes], [result length],
                                     NULL);
    
    if (status != kCCSuccess) {
        NSLog(@"Error: Failed to encrypt data");
        return nil;
    }
    
    return result;
}

// Método para incrementar el contador GCM
void GcmInc32(unsigned char *counterBlock) {
    int num = 16;
    int num2 = num - 4;
    for (int i = num - 1; i >= num2; i--) {
        counterBlock[i] += 1;
        if (counterBlock[i] > 0) {
            break;
        }
    }
}

- (NSData *)encrypt:(NSData *)key plaintext:(NSData *)plaintext {
    NSMutableData *result = [NSMutableData dataWithLength:16];
    
    CCCryptorRef cryptor = NULL;
    CCCryptorStatus status = CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, 
                                             key.bytes, key.length, NULL, &cryptor);
    
    if (status != kCCSuccess) {
        NSLog(@"❌ Error creando el cifrador AES.");
        return nil;
    }
    
    size_t dataOutMoved = 0;
    status = CCCryptorUpdate(cryptor, plaintext.bytes, plaintext.length, 
                             result.mutableBytes, result.length, &dataOutMoved);
    
    if (status != kCCSuccess) {
        NSLog(@"❌ Error cifrando con AES.");
        CCCryptorRelease(cryptor);
        return nil;
    }
    
    CCCryptorRelease(cryptor);
    return result;
}

- (void)gcmInc32:(NSMutableData *)counterBlock {
    NSUInteger num = 16;
    NSUInteger num2 = num - 4;
    
    uint8_t *bytes = (uint8_t *)counterBlock.mutableBytes;
    
    for (NSInteger i = num - 1; i >= (NSInteger)num2; i--) {
        bytes[i] += 1;
        if (bytes[i] > 0) {
            break;
        }
    }
}

- (void)xorBytes:(NSMutableData *)outData outOffset:(NSUInteger)outOffset 
          input:(NSData *)inData inOffset:(NSUInteger)inOffset mask:(NSData *)mask {
    
    NSUInteger num = MIN(mask.length, MIN(outData.length - outOffset, inData.length - inOffset));
    uint8_t *outBytes = (uint8_t *)outData.mutableBytes;
    const uint8_t *inBytes = (const uint8_t *)inData.bytes;
    const uint8_t *maskBytes = (const uint8_t *)mask.bytes;
    
    for (NSUInteger i = 0; i < num; i++) {
        outBytes[outOffset + i] = inBytes[inOffset + i] ^ maskBytes[i];
    }
}

// Método para realizar CounterCrypt
- (NSData *)counterCrypt:(NSData *)input counter:(NSMutableData *)counter key:(NSData *)key {
    NSMutableData *output = [NSMutableData dataWithLength:input.length];
    NSData *mask = nil;
    
    for (NSUInteger i = 0; i < input.length; i += 16) {
        mask = [self encrypt:key plaintext:counter];
        [self gcmInc32:counter];
        [self xorBytes:output outOffset:i input:input inOffset:i mask:mask];
    }
    
    return output;
}


- (NSData *)pack64Bit:(uint64_t)value {
    uint64_t bigEndianValue = CFSwapInt64HostToBig(value);
    return [NSData dataWithBytes:&bigEndianValue length:sizeof(bigEndianValue)];
}

- (uint64_t)unpack64Bit:(NSData *)data {
    uint64_t bigEndianValue;
    [data getBytes:&bigEndianValue length:sizeof(bigEndianValue)];
    return CFSwapInt64BigToHost(bigEndianValue);
}



- (void)parseKeyBag:(NSData *)data {
    ClassKey *currentClassKey = nil;
    for (NSDictionary *block in [self loopTLVBlocks:data]) {
        NSString *tag = block[@"tag"];
        NSData *blockData = block[@"data"];
        int dataAsInt = (int)[self getIntFromData:blockData];
        if ([tag isEqualToString:@"TYPE"]) {
            self.type = dataAsInt;
            if (self.type > 3) {
                @throw [NSException exceptionWithName:@"InvalidTypeException" reason:[NSString stringWithFormat:@"FAIL: keybag type > 3 : %d", self.type] userInfo:nil];
            }
        } else if ([tag isEqualToString:@"UUID"] && self.UUID == nil) {
            self.UUID = blockData;
        } else if ([tag isEqualToString:@"WRAP"] && self.wrap == 0) {
            self.wrap = dataAsInt;
        } else if ([tag isEqualToString:@"UUID"]) {
            if (currentClassKey != nil) {
                self.classKeys[@(currentClassKey.CLAS)] = currentClassKey;
            }
            currentClassKey = [[ClassKey alloc] init];
            currentClassKey.UUID = blockData;
        } else if ([@[@"WRAP", @"CLAS", @"KTYP", @"WPKY"] containsObject:tag] && currentClassKey != nil) {
            if ([tag isEqualToString:@"CLAS"]) {
                currentClassKey.CLAS = dataAsInt;
            } else if ([tag isEqualToString:@"KTYP"]) {
                currentClassKey.KTYP = dataAsInt;
            } else if ([tag isEqualToString:@"WPKY"]) {
                currentClassKey.WPKY = blockData;
            } else if ([tag isEqualToString:@"WRAP"]) {
                currentClassKey.WRAP = dataAsInt;
            }
        } else {
            self.attr[tag] = blockData;
        }
    }
    if (currentClassKey != nil) {
        self.classKeys[@(currentClassKey.CLAS)] = currentClassKey;
    }
}


- (NSArray<NSDictionary *> *)loopTLVBlocks:(NSData *)data {
    NSMutableArray<NSDictionary *> *blocks = [NSMutableArray array];
    NSUInteger i = 0;
    while (i + 8 <= data.length) {
        NSData *tagData = [data subdataWithRange:NSMakeRange(i, 4)];
        NSData *lengthData = [data subdataWithRange:NSMakeRange(i + 4, 4)];
        int length = [self getIntFromData:lengthData];
        NSData *blockData = [data subdataWithRange:NSMakeRange(i + 8, length)];
        NSString *tag = [[NSString alloc] initWithData:tagData encoding:NSASCIIStringEncoding];
        [blocks addObject:@{@"tag": tag, @"data": blockData}];
        i += 8 + length;
    }
    return blocks;
}

- (int)getIntFromData:(NSData *)data {
    uint32_t bigEndianValue;
    [data getBytes:&bigEndianValue length:sizeof(bigEndianValue)];
    return CFSwapInt32BigToHost(bigEndianValue);
}

+ (NSArray *)unpackWithFormat:(NSString *)fmt bytes:(NSData *)bytes {
    NSMutableArray *result = [NSMutableArray array];
    if (fmt.length < 1) {
        @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Format string cannot be empty." userInfo:nil];
    }

    BOOL useLittleEndian = NO;
    if ([fmt hasPrefix:@"<"]) {
        useLittleEndian = YES;
        fmt = [fmt substringFromIndex:1];
    } else if ([fmt hasPrefix:@">"]) {
        useLittleEndian = NO;
        fmt = [fmt substringFromIndex:1];
    }

    const char *format = [fmt UTF8String];
    const uint8_t *bytePtr = bytes.bytes;
    NSUInteger length = bytes.length;
    NSUInteger offset = 0;

    for (NSUInteger i = 0; format[i] != '\0'; i++) {
        char type = format[i];
        switch (type) {
            case 'B': { // Unsigned Byte
                if (offset + 1 > length) @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Insufficient bytes for type B" userInfo:nil];
                uint8_t value = bytePtr[offset];
                [result addObject:@(value)];
                offset += 1;
                break;
            }
            case 'H': { // Unsigned Short
                if (offset + 2 > length) @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Insufficient bytes for type H" userInfo:nil];
                uint16_t value;
                memcpy(&value, bytePtr + offset, 2);
                if (useLittleEndian) {
                    value = CFSwapInt16LittleToHost(value);
                } else {
                    value = CFSwapInt16BigToHost(value);
                }
                [result addObject:@(value)];
                offset += 2;
                break;
            }
            case 'I':
            case 'L':
            case 'l': { // Unsigned Integer or Long or 'l' as 32-bit integer
                if (offset + 4 > length) @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Insufficient bytes for type I/L/l" userInfo:nil];
                uint32_t value;
                memcpy(&value, bytePtr + offset, 4);
                if (useLittleEndian) {
                    value = CFSwapInt32LittleToHost(value);
                } else {
                    value = CFSwapInt32BigToHost(value);
                }
                [result addObject:@(value)];
                offset += 4;
                break;
            }
            case 'Q': { // Unsigned Long Long
                if (offset + 8 > length) @throw [NSException exceptionWithName:@"ArgumentException" reason:@"Insufficient bytes for type Q" userInfo:nil];
                uint64_t value;
                memcpy(&value, bytePtr + offset, 8);
                if (useLittleEndian) {
                    value = CFSwapInt64LittleToHost(value);
                } else {
                    value = CFSwapInt64BigToHost(value);
                }
                [result addObject:@(value)];
                offset += 8;
                break;
            }
            default:
                @throw [NSException exceptionWithName:@"ArgumentException" reason:[NSString stringWithFormat:@"Invalid character found in format string: %c", type] userInfo:nil];
                break;
        }
    }

    if (offset != length) {
        @throw [NSException exceptionWithName:@"ArgumentException" reason:@"The number of bytes provided does not match the total length of the format string." userInfo:nil];
    }

    return [result copy];
}


@end
