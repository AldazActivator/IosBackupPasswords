/*     _    _     _           ____              */
/*    / \  | | __| | __ _ ___|  _ \  _____   __ */
/*   / _ \ | |/ _` |/ _` |_  / | | |/ _ \ \ / / */
/*  / ___ \| | (_| | (_| |/ /| |_| |  __/\ V /  */
/* /_/   \_\_|\__,_|\__,_/___|____/ \___| \_/   */

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#import "ClassKey.h"

@interface KeyBag : NSObject

// 🔐 Propiedades principales del KeyBag
@property (nonatomic, assign) int type;
@property (nonatomic, assign) int wrap;
@property (nonatomic, strong) NSData *UUID;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSData *> *attr;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, ClassKey *> *classKeys;

// 🏗 Inicializador
- (instancetype)initWithData:(NSData *)data;

// 🔓 Desbloquear con contraseña
- (BOOL)unlockWithPassphrase:(NSString *)passPhrase;

// 🔑 Desempaquetar clave para una clase específica
- (NSData *)unwrapKeyForClass:(int)manifestClass manifestKey:(NSData *)manifestKey;

// 📦 Unpacking con formato específico
+ (NSArray *)unpackWithFormat:(NSString *)fmt bytes:(NSData *)bytes;

// 🔑 Obtener clave desencriptada
- (NSData *)getKeyDecrypt:(NSInteger)manifestClass withWrappedKey:(NSData *)wkey;

// 🛠 Counter Crypt (AES-CTR)
- (NSData *)counterCrypt:(NSData *)input counter:(NSMutableData *)counter key:(NSData *)key;

// 🔒 Cifrado AES-ECB
- (NSData *)encrypt:(NSData *)key plaintext:(NSData *)plaintext;

// 🔄 Incremento del contador en GCM
- (void)gcmInc32:(NSMutableData *)counterBlock;

// ✖️ XOR entre bytes
- (void)xorBytes:(NSMutableData *)outData outOffset:(NSUInteger)outOffset 
          input:(NSData *)inData inOffset:(NSUInteger)inOffset mask:(NSData *)mask;

@end

