// DBFileManager.h

#import <Foundation/Foundation.h>
#import "KeyBag.h"

@interface DBFileManager : NSObject

- (NSArray<DBFileManager *> *)getFilesForPath:(NSString *)path inDatabase:(NSString *)dbFilePath;
@property (nonatomic, strong) NSString *fileID;
@property (nonatomic, strong) NSString *relativePath;
@property (nonatomic, strong) NSData *file;
@property (nonatomic, strong) NSString *backupDir;

- (NSData *)decryptAES:(NSData *)data withKey:(NSData *)key iv:(NSData *)iv;

@end
