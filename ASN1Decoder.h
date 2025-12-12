//
//  NSObject+UID.h
//  FindMyPET
//
//  Created by iAldaz on 14/05/24.
//

// ASN1Decoder.h
#import <Foundation/Foundation.h>

@interface ITag : NSObject
@property (nonatomic, assign) uint8_t tagNumber;
@property (nonatomic, assign) BOOL isConstructed;
@property (nonatomic, assign) BOOL isUniversal;
@property (nonatomic, strong) NSMutableArray<ITag *> *childs;
@property (nonatomic, strong) NSData *content;

- (instancetype)initWithData:(NSData *)data atIndex:(NSUInteger *)index;
- (BOOL)isEoc;
@end

@interface ASN1Decoder : NSObject
+ (ITag *)decode:(NSData *)data;
+ (ITag *)decode:(NSData *)data atIndex:(NSUInteger *)index; // Nueva función añadida
+ (NSArray<ITag *> *)desctructurizeASN1:(ITag *)tag;
@end
