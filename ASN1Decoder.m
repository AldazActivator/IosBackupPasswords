// ASN1Decoder.m
#import "ASN1Decoder.h"

@implementation ITag
- (instancetype)initWithData:(NSData *)data atIndex:(NSUInteger *)index {
    self = [super init];
    if (self) {
        uint8_t tagByte = ((uint8_t *)data.bytes)[(*index)++];
        _isConstructed = (tagByte & 0x20) != 0;
        _isUniversal = (tagByte & 0xC0) == 0;
        _tagNumber = tagByte & 0x1F;
        _childs = [NSMutableArray array];
    }
    return self;
}

- (BOOL)isEoc {
    return _tagNumber == 0 && !_isConstructed;
}
@end

@implementation ASN1Decoder

+ (NSNumber *)decodeLength:(NSData *)data atIndex:(NSUInteger *)index {
    if (*index >= data.length) {
        NSLog(@"❌ decodeLength: Index fuera de rango.");
        return nil;
    }

    uint8_t firstByte;
    [data getBytes:&firstByte range:NSMakeRange(*index, 1)];
    (*index)++;

    uint8_t num2 = firstByte & 0x7F;
    if (num2 == firstByte) {
        return @(num2);
    }

    if (num2 == 0) {
        return nil;
    }

    if (num2 > 6) {
        NSLog(@"❌ decodeLength: Longitud mayor a 48 bits no soportada. Ignorando...");
        return nil;
    }

    uint32_t num = 0;
    for (int i = 0; i < num2; i++) {
        if (*index >= data.length) {
            NSLog(@"❌ decodeLength: Lectura fuera de rango.");
            return nil;
        }

        uint8_t byte;
        [data getBytes:&byte range:NSMakeRange(*index, 1)];
        (*index)++;

        num = (num << 8) | byte;
    }

    return @(num);
}

+ (void)getChilds:(NSData *)data tag:(ITag *)tag length:(NSNumber *)length start:(NSUInteger)start {
    NSUInteger i = start;

    while (i < data.length && (!length || i < start + length.unsignedIntegerValue)) {

        ITag *child = [[ITag alloc] initWithData:data atIndex:&i];

        if (!child) {
            NSLog(@"❌ getChilds: Fallo en la creación del hijo. Offset %lu", (unsigned long)i);
            break;
        }

        NSNumber *childLength = [self decodeLength:data atIndex:&i];

        if (!childLength) {
            NSLog(@"❌ getChilds: Longitud inválida en offset %lu. Ignorando este hijo...", (unsigned long)i);
            continue;
        }

        if (child.isConstructed) {
            [self getChilds:data tag:child length:childLength start:i];
        } else {
            if (i + childLength.unsignedIntegerValue > data.length) {
                NSLog(@"❌ getChilds: Invalid range {i:%lu, length:%lu} exceeds data length %lu",
                      (unsigned long)i, (unsigned long)childLength.unsignedIntegerValue, (unsigned long)data.length);
                return;
            }

            child.content = [data subdataWithRange:NSMakeRange(i, childLength.unsignedIntegerValue)];
            i += childLength.unsignedIntegerValue;
        }

        [tag.childs addObject:child];
    }
}

+ (ITag *)decode:(NSData *)data {

    NSUInteger i = 0;
    ITag *tag = [[ITag alloc] initWithData:data atIndex:&i];

    NSNumber *len = [self decodeLength:data atIndex:&i];
    if (!len) {
        NSLog(@"❌ decode: Longitud inválida. Ignorando este nodo...");
        return nil;
    }

    NSUInteger num = i;
    if (tag.isConstructed) {
        [self getChilds:data tag:tag length:len start:num];

        // **💡 Nueva validación: Si no tiene hijos después de `getChilds`, algo salió mal**
        if (tag.childs.count == 0) {
            NSLog(@"⚠️ decode: Nodo construido sin hijos. Posible error en parsing.");
        }

    } else if (tag.isUniversal && (tag.tagNumber == 3 || tag.tagNumber == 4)) {
        @try {
            if (tag.tagNumber == 3 && ((uint8_t *)data.bytes)[++i] != 0) {
                NSLog(@"❌ decode: BitString con bits no usados. Ignorando...");
                return nil;
            }
            [self getChilds:data tag:tag length:len start:num];

            for (ITag *child in tag.childs) {
                if ([child isEoc]) {
                    NSLog(@"❌ decode: Encontrado EOC inválido en contenido.");
                    return nil;
                }
            }
        } @catch (NSException *e) {
            NSLog(@"⚠️ decode: Excepción atrapada en parsing. Eliminando hijos...");
            [tag.childs removeAllObjects];
        }
    }

    // **📌 Última validación antes de devolver `tag`**
    if (tag.childs.count == 0) {
        if (!len) {
            NSLog(@"❌ decode: Longitud inválida en offset %lu. Ignorando este nodo...", (unsigned long)num);
            return nil;
        }

        if (num + len.unsignedIntegerValue > data.length) {
            NSLog(@"❌ decode: Invalid range {num:%lu, length:%lu} exceeds data length %lu",
                  (unsigned long)num, (unsigned long)len.unsignedIntegerValue, (unsigned long)data.length);
            return nil;
        }

        tag.content = [data subdataWithRange:NSMakeRange(num, len.unsignedIntegerValue)];
    }

    return tag;
}


+ (ITag *)decode:(NSData *)data atIndex:(NSUInteger *)index {
    if (*index >= data.length) {
        NSLog(@"❌ decode: Índice fuera de rango (%lu)", (unsigned long)*index);
        return nil;
    }

    ITag *tag = [[ITag alloc] initWithData:data atIndex:index];

    NSNumber *len = [self decodeLength:data atIndex:index];
    if (!len) {
        NSLog(@"❌ decode: Longitud inválida. Ignorando nodo...");
        return nil;
    }

    NSUInteger num = *index;

    if (tag.isConstructed) {
        [self getChilds:data tag:tag length:len start:num];
    } else if (tag.isUniversal && (tag.tagNumber == 3 || tag.tagNumber == 4)) {
        @try {
            if (tag.tagNumber == 3 && ((uint8_t *)data.bytes)[(*index)++] != 0) {
                NSLog(@"❌ decode: BitString con bits no usados. Ignorando...");
                return nil;
            }
            [self getChilds:data tag:tag length:len start:num];
            for (ITag *child in tag.childs) {
                if ([child isEoc]) {
                    NSLog(@"❌ decode: Encontrado EOC inválido en contenido.");
                    return nil;
                }
            }
        } @catch (NSException *e) {
            [tag.childs removeAllObjects];
        }
    }

    if (tag.childs.count == 0) {
        if (!len) {
            NSLog(@"❌ decode: Longitud inválida en offset %lu. Ignorando nodo...", (unsigned long)num);
            return nil;
        }

        if (num + len.unsignedIntegerValue > data.length) {
            NSLog(@"❌ decode: Rango inválido {num:%lu, length:%lu} excede longitud %lu",
                  (unsigned long)num, (unsigned long)len.unsignedIntegerValue, (unsigned long)data.length);
            return nil;
        }

        tag.content = [data subdataWithRange:NSMakeRange(num, len.unsignedIntegerValue)];
    }

    return tag;
}


+ (NSArray<ITag *> *)desctructurizeASN1:(ITag *)tag {
    NSMutableArray<ITag *> *flatList = [NSMutableArray array];

    if (!tag) {
        NSLog(@"❌ desctructurizeASN1: El tag es nulo. Ignorando...");
        return flatList;
    }

    NSMutableArray<ITag *> *queue = [NSMutableArray arrayWithObject:tag];

    while (queue.count > 0) {
        ITag *currentTag = queue.firstObject;
        [queue removeObjectAtIndex:0];

        if (currentTag.childs.count > 0) {
            [queue addObjectsFromArray:currentTag.childs];
        } else {
            [flatList addObject:currentTag]; // Solo agregamos los nodos sin hijos
        }
    }

    return [flatList copy];
}

@end
