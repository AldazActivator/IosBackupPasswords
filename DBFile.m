// DBFileManager.m

#import "DBFile.h"
#import "UID.h"
#import <sqlite3.h>
#import <CommonCrypto/CommonCrypto.h>
#import <CoreFoundation/CoreFoundation.h>
#import <Foundation/Foundation.h>
#import <objc/runtime.h>


@implementation DBFileManager

- (NSArray<DBFileManager *> *)getFilesForPath:(NSString *)path inDatabase:(NSString *)dbFilePath {
    NSMutableArray<DBFileManager *> *results = [NSMutableArray array];
    sqlite3 *db;
    sqlite3_stmt *statement;

    NSString *dbPath = [dbFilePath stringByAppendingPathComponent:@"Manifest.db"];
    const char *dbPathCString = [dbPath UTF8String];

    if (sqlite3_open(dbPathCString, &db) == SQLITE_OK) {
        NSString *query = [NSString stringWithFormat:@"SELECT fileID, relativePath, file FROM Files WHERE relativePath LIKE '%@%%' ORDER BY domain, relativePath", path];
        const char *queryCString = [query UTF8String];

        if (sqlite3_prepare_v2(db, queryCString, -1, &statement, NULL) == SQLITE_OK) {
            while (sqlite3_step(statement) == SQLITE_ROW) {
                DBFileManager *dbFile = [[DBFileManager alloc] init];
                dbFile.backupDir = TemporaryDir_dev();
                dbFile.fileID = [NSString stringWithUTF8String:(const char *)sqlite3_column_text(statement, 0)];
                dbFile.relativePath = [NSString stringWithUTF8String:(const char *)sqlite3_column_text(statement, 1)];
                dbFile.file = [NSData dataWithBytes:sqlite3_column_blob(statement, 2) length:sqlite3_column_bytes(statement, 2)];
                [results addObject:dbFile];
            }
            sqlite3_finalize(statement);
        } else {
            NSLog(@"Failed to prepare SQL statement: %s", sqlite3_errmsg(db));
        }
        sqlite3_close(db);
    } else {
        NSLog(@"Failed to open database: %s", sqlite3_errmsg(db));
    }
    return results;
}




NSString *TemporaryDir_dev(void) {
    NSArray *paths = NSSearchPathForDirectoriesInDomains(NSCachesDirectory, NSUserDomainMask, YES);
    NSString *path = nil;
    if ([paths count] > 0) {
        path = paths[0];
    }
    NSString *pathDirNew = [NSString stringWithFormat:@"%@/apple-device-macbook-isAuth.us", path];
    return pathDirNew;
}

- (NSData *)decryptAES:(NSData *)data withKey:(NSData *)key iv:(NSData *)iv {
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


@end
