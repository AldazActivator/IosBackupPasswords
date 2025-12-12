//
//  ClassKey.h
//  FindMyPET
//
//  Created by iAldaz on 14/05/24.
//
/*     _    _     _           ____              */
/*    / \  | | __| | __ _ ___|  _ \  _____   __ */
/*   / _ \ | |/ _` |/ _` |_  / | | |/ _ \ \ / / */
/*  / ___ \| | (_| | (_| |/ /| |_| |  __/\ V /  */
/* /_/   \_\_|\__,_|\__,_/___|____/ \___| \_/   */


#import <Foundation/Foundation.h>


@interface ClassKey : NSObject

@property (nonatomic, assign) int CLAS;
@property (nonatomic, strong) NSData *UUID;
@property (nonatomic, assign) int WRAP;
@property (nonatomic, assign) int KTYP;
@property (nonatomic, strong) NSData *WPKY;
@property (nonatomic, strong) NSData *key;

@end
