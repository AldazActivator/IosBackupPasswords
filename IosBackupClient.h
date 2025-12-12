//
//  NSObject+IosBackupClient.h
//  FindMyPET
//
//  Created by iAldaz on 15/05/24.
//

#import <Foundation/Foundation.h>
#import "KeyBag.h"
#import "DBFile.h"
#import "UID.h"

NS_ASSUME_NONNULL_BEGIN

@interface IosBackupClient : NSObject

@property (nonatomic, strong) NSString *tempFilePath;
@property (nonatomic, strong) NSString *backupDir;
@property (nonatomic, strong) NSString *passPhrase;
@property (nonatomic, strong) KeyBag *keybag;
@property (nonatomic, assign) BOOL unlocked;


@end

NS_ASSUME_NONNULL_END
