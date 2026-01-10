/*     _    _     _           ____              */
/*    / \  | | __| | __ _ ___|  _ \  _____   __ */
/*   / _ \ | |/ _` |/ _` |_  / | | |/ _ \ \ / / */
/*  / ___ \| | (_| | (_| |/ /| |_| |  __/\ V /  */
/* /_/   \_\_|\__,_|\__,_/___|____/ \___| \_/   */

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonCrypto.h>
#import "ClassKey.h"

@interface KeyBag : NSObject

@property (nonatomic, assign) int type;
@property (nonatomic, assign) int wrap;
@property (nonatomic, strong) NSData *UUID;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSData *> *attr;
@property (nonatomic, strong) NSMutableDictionary<NSNumber *, ClassKey *> *classKeys;

- (instancetype)initWithData:(NSData *)data;

- (BOOL)unlockWithPassphrase:(NSString *)passPhrase;

- (NSData *)unwrapKeyForClass:(int)manifestClass manifestKey:(NSData *)manifestKey;

+ (NSArray *)unpackWithFormat:(NSString *)fmt bytes:(NSData *)bytes;

- (NSData *)getKeyDecrypt:(NSInteger)manifestClass withWrappedKey:(NSData *)wkey;

- (NSData *)counterCrypt:(NSData *)input counter:(NSMutableData *)counter key:(NSData *)key;

- (NSData *)encrypt:(NSData *)key plaintext:(NSData *)plaintext;

- (void)gcmInc32:(NSMutableData *)counterBlock;

- (void)xorBytes:(NSMutableData *)outData outOffset:(NSUInteger)outOffset 
          input:(NSData *)inData inOffset:(NSUInteger)inOffset mask:(NSData *)mask;

@end

