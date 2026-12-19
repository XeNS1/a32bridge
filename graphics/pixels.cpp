#include "internal.h"
namespace a32bridge::graphics {
// GL_PIXEL_STORE state belongs to the context. 2D uploads ignore both image
// fields, even when a previous 3D upload set a nonzero GL_UNPACK_SKIP_IMAGES.
// Calculate through the last pixel, never the padding after the last row.
std::optional<PixelLayout> PixelStore::layout(Word width,Word height,Word depth,unsigned bytes,bool volume) const {
    if (!width || !height || !depth) return PixelLayout{};
    const std::uint64_t row=std::uint64_t{width}*bytes;
    const std::uint64_t stride=std::uint64_t{row_length?row_length:width}*bytes;
    const auto pitch=(stride+alignment-1)&~std::uint64_t{alignment-1};
    const auto layerRows=volume && image_height?image_height:height;
    const auto layersSkipped=volume?skip_images:0u;
    const auto startRow=std::uint64_t{layersSkipped}*layerRows+skip_rows;
    const auto finalRow=startRow+std::uint64_t{depth-1}*layerRows+height-1;
    // Avoid a product overflowing even when all pixel store values are INT_MAX.
    if (!pitch || finalRow>transferLimit/pitch) return std::nullopt;
    const auto skip=std::uint64_t{skip_pixels}*bytes;
    const auto size=finalRow*pitch+skip+row;
    if (size>transferLimit) return std::nullopt;
    return PixelLayout{startRow*pitch+skip,row,pitch,depth>1?pitch*layerRows:0,size};
}

namespace {
Word* pixelParameter(Context& ctx,GLenum key) {
    switch (key) {
    case GL_PACK_ALIGNMENT:return &ctx.pack.alignment;
    case GL_PACK_ROW_LENGTH:return &ctx.pack.row_length;
    case GL_PACK_SKIP_PIXELS:return &ctx.pack.skip_pixels;
    case GL_PACK_SKIP_ROWS:return &ctx.pack.skip_rows;
    case GL_UNPACK_ALIGNMENT:return &ctx.unpack.alignment;
    case GL_UNPACK_ROW_LENGTH:return &ctx.unpack.row_length;
    case GL_UNPACK_SKIP_PIXELS:return &ctx.unpack.skip_pixels;
    case GL_UNPACK_SKIP_ROWS:return &ctx.unpack.skip_rows;
    case GL_UNPACK_IMAGE_HEIGHT:return &ctx.unpack.image_height;
    case GL_UNPACK_SKIP_IMAGES:return &ctx.unpack.skip_images;
    default:return nullptr;
    }
}
// A PBO changes the final pointer argument to a byte offset, including zero.
bool validOffset(const BufferRef& object,Word offset,std::size_t span) {
    return !object->mapping.native && offset<=object->size && span<=object->size-offset;
}
template<class Fn> void pixelRanges(const PixelLayout& layout,Word height,Word depth,Fn fn) {
    if (!layout.span) return;
    // Rows and images may overlap. Coalesce them so work stays bounded
    // by the transferred span even for very small row or image strides.
    if (depth>1 && layout.slice<=layout.pitch*height) {
        height+=Word((depth-1)*(layout.slice/layout.pitch));
        depth=1;
    }
    const auto layerSize=(height-1)*layout.pitch+layout.row;
    if (layout.row>=layout.pitch && (depth==1 || layout.slice<=layerSize)) {
        fn(layout.skip,layout.span-layout.skip);
        return;
    }
    for (Word z=0;z<depth;++z) {
        const auto base=layout.skip+z*layout.slice;
        if (layout.row>=layout.pitch) fn(base,layerSize);
        else for (Word y=0;y<height;++y) fn(base+layout.pitch*y,layout.row);
    }
}
unsigned pixelBytes(GLenum format,GLenum type) {
    unsigned channels=0;
    switch (format) {
    case GL_ALPHA:case GL_LUMINANCE:case GL_DEPTH_COMPONENT:case GL_RED:case GL_RED_INTEGER: channels=1;break;
    case GL_LUMINANCE_ALPHA:case GL_RG:case GL_RG_INTEGER: channels=2;break;
    case GL_RGB:case GL_RGB_INTEGER: channels=3;break;
    case GL_RGBA:case GL_RGBA_INTEGER:case 0x80e1: channels=4;break; // BGRA_EXT
    case GL_DEPTH_STENCIL: return type==GL_UNSIGNED_INT_24_8?4:type==GL_FLOAT_32_UNSIGNED_INT_24_8_REV?8:0; // DEPTH_STENCIL / UNSIGNED_INT_24_8
    default:return 0;
    }
    switch (type) {
    case GL_UNSIGNED_BYTE:case GL_BYTE:return channels;
    case GL_UNSIGNED_SHORT:case GL_SHORT:case 0x8d61:case 0x140b:return channels*2;
    case GL_UNSIGNED_INT:case GL_INT:case GL_FLOAT:return channels*4;
    case GL_UNSIGNED_INT_2_10_10_10_REV:case GL_UNSIGNED_INT_10F_11F_11F_REV:
    case GL_UNSIGNED_INT_5_9_9_9_REV:return 4;
    case GL_UNSIGNED_SHORT_4_4_4_4:case GL_UNSIGNED_SHORT_5_5_5_1:
    case GL_UNSIGNED_SHORT_5_6_5:return 2;
    default:return 0;
    }
}

std::size_t stateCount(GLenum key) {
    switch (key) {
    case GL_VIEWPORT:case GL_SCISSOR_BOX:case GL_COLOR_WRITEMASK:case GL_COLOR_CLEAR_VALUE:
    case GL_BLEND_COLOR:case 0x0b00:case 0x0b03:case 0x0b53:case 0x0b66:
        return 4; // ES1 current color, texture coordinates, ambient and fog colors
    case 0x0b02:case 0x8129:return 3; // ES1 normal and point attenuation
    case GL_DEPTH_RANGE:case GL_ALIASED_POINT_SIZE_RANGE:case GL_ALIASED_LINE_WIDTH_RANGE:
    case GL_MAX_VIEWPORT_DIMS:case 0x0b12:case 0x0b22:return 2;
    case 0x0ba6:case 0x0ba7:case 0x0ba8:return 16; // ES1 matrices
    case GL_COMPRESSED_TEXTURE_FORMATS:case GL_SHADER_BINARY_FORMATS:case 0x87ff: {
        GLint n=0;
        glGetIntegerv(key==GL_COMPRESSED_TEXTURE_FORMATS?GL_NUM_COMPRESSED_TEXTURE_FORMATS:
                      key==GL_SHADER_BINARY_FORMATS?GL_NUM_SHADER_BINARY_FORMATS:0x87fe,&n);
        require(n>=0 && n<=4096,"format list size");
        return n;
    }
    default:return 1;
    }
}
template<class T> void state(Context& ctx,const Arguments& a,void(*fn)(GLenum,T*)) {
    const auto count=stateCount(a[0]);
    a.writable(a[1],count*sizeof(T));
    // Always leave space for a matrix. Some ES1 drivers write a fourth
    // component for CURRENT_NORMAL. Only its three defined values cross.
    std::array<T,16> small{};
    std::vector<T> extra;
    if (count>small.size()) extra.resize(count);
    auto* values=extra.empty()?small.data():extra.data();
    if (ctx.checked([&]{ fn(a[0],values); })) a.write(a[1],values,count);
}
unsigned parameterCount(GLenum key) {
    return key==0x8b9d || key==0x1004 || key==0x8e46 ? 4:1; // crop, border colour, swizzle
}
template<class T> std::optional<T> query(Context& ctx,const Arguments& a,void(*fn)(GLuint,GLenum,T*),unsigned count=1) {
    T values[16]{};
    a.writable(a[2],count*sizeof(T));
    if (!ctx.checked([&]{ fn(a[0],a[1],values); })) return std::nullopt;
    a.write(a[2],values,count);
    return values[0];
}
template<class T> void parameter(const Arguments& a,void(*fn)(GLenum,GLenum,const T*)) {
    T values[4]{};
    a.read(a[2],values,parameterCount(a[1]));
    fn(a[0],a[1],values);
}
}

Word Bridge::Impl::glData(Op op,Context& ctx,const Arguments& a) {
    switch (op) {
    case Op::glGetBooleanv:state(ctx,a,glGetBooleanv);break;
    case Op::glGetFloatv:state(ctx,a,glGetFloatv);break;
    case Op::glGetIntegerv:state(ctx,a,glGetIntegerv);break;
    case Op::glGetInteger64v:state(ctx,a,glGetInteger64v);break;
    case Op::glGetIntegeri_v:query(ctx,a,glGetIntegeri_v);break;
    case Op::glGetInteger64i_v:query(ctx,a,glGetInteger64i_v);break;
    case Op::glGetBufferParameteri64v:query(ctx,a,glGetBufferParameteri64v);break;
    case Op::glGetQueryiv:query(ctx,a,glGetQueryiv);break;
    case Op::glGetQueryObjectuiv:query(ctx,a,glGetQueryObjectuiv);break;
    case Op::glGetSamplerParameteriv:query(ctx,a,glGetSamplerParameteriv,parameterCount(a[1]));break;
    case Op::glGetSamplerParameterfv:query(ctx,a,glGetSamplerParameterfv,parameterCount(a[1]));break;
    case Op::glSamplerParameteriv:parameter(a,glSamplerParameteriv);break;
    case Op::glSamplerParameterfv:parameter(a,glSamplerParameterfv);break;
    case Op::glGetVertexAttribIiv:query(ctx,a,glGetVertexAttribIiv,a[1]==GL_CURRENT_VERTEX_ATTRIB?4:1);break;
    case Op::glGetVertexAttribIuiv:query(ctx,a,glGetVertexAttribIuiv,a[1]==GL_CURRENT_VERTEX_ATTRIB?4:1);break;
    case Op::glGetBufferParameteriv:query(ctx,a,glGetBufferParameteriv);break;
    case Op::glGetShaderiv: {
        const auto status=query(ctx,a,glGetShaderiv);
        if (status && a[1]==GL_COMPILE_STATUS) {
            ++stats.shader_checks;
            if (!*status) ++stats.shader_failures;
        }
        break;
    }
    case Op::glGetProgramiv: {
        const auto status=query(ctx,a,glGetProgramiv,a[1]==0x8267?3:1);
        if (status && a[1]==GL_LINK_STATUS) {
            ++stats.link_checks;
            if (!*status) ++stats.link_failures;
        }
        break;
    }
    case Op::glGetRenderbufferParameteriv:query(ctx,a,glGetRenderbufferParameteriv);break;
    case Op::glGetTexParameteriv:query(ctx,a,glGetTexParameteriv,parameterCount(a[1]));break;
    case Op::glGetTexParameterfv:query(ctx,a,glGetTexParameterfv,parameterCount(a[1]));break;
    case Op::glGetVertexAttribiv:query(ctx,a,glGetVertexAttribiv,a[1]==GL_CURRENT_VERTEX_ATTRIB?4:1);break;
    case Op::glGetVertexAttribfv:query(ctx,a,glGetVertexAttribfv,a[1]==GL_CURRENT_VERTEX_ATTRIB?4:1);break;
    case Op::glGetFramebufferAttachmentParameteriv: {
        GLint value=0;
        a.writable(a[3],4);
        if (ctx.checked([&]{ glGetFramebufferAttachmentParameteriv(a[0],a[1],a[2],&value); }))
            a.store(a[3],value);
        break;
    }
    case Op::glPixelStorei: {
        auto* value=pixelParameter(ctx,a[0]);
        if (!value) return fail(ctx,GL_INVALID_ENUM);
        if (a[1]>INT32_MAX) return fail(ctx,GL_INVALID_VALUE);
        if ((a[0]==GL_PACK_ALIGNMENT || a[0]==GL_UNPACK_ALIGNMENT)
            && a[1]!=1 && a[1]!=2 && a[1]!=4 && a[1]!=8) return fail(ctx,GL_INVALID_VALUE);
        if (ctx.checked([&]{glPixelStorei(a[0],a[1]);})) *value=a[1];
        break;
    }
    case Op::glTexParameteriv:parameter(a,glTexParameteriv);break;
    case Op::glTexParameterfv:parameter(a,glTexParameterfv);break;
    case Op::glCompressedTexImage2D:case Op::glCompressedTexSubImage2D:
    case Op::glCompressedTexImage3D:case Op::glCompressedTexSubImage3D: {
        const bool volume=op==Op::glCompressedTexImage3D || op==Op::glCompressedTexSubImage3D;
        const bool sub=op==Op::glCompressedTexSubImage2D || op==Op::glCompressedTexSubImage3D;
        const unsigned arg=volume?(sub?9:7):(sub?7:6);
        const auto size=a[arg],address=a[arg+1];
        if (size>transferLimit) return fail(ctx,GL_INVALID_VALUE);
        const auto& pbo=ctx.unpack_buffer;
        if (pbo && !validOffset(pbo,address,size)) return fail(ctx,GL_INVALID_OPERATION);
        if (!pbo && !address && size && sub) return fail(ctx,GL_INVALID_VALUE);
        const auto data=a.array<GLubyte>(address,address && !pbo?size:0);
        const auto* source=pbo?reinterpret_cast<const void*>(std::uintptr_t{address}):data.data();
        if (volume && sub)
            glCompressedTexSubImage3D(a[0],a[1],a[2],a[3],a[4],a[5],a[6],a[7],a[8],size,source);
        else if (volume) glCompressedTexImage3D(a[0],a[1],a[2],a[3],a[4],a[5],a[6],size,source);
        else if (sub) glCompressedTexSubImage2D(a[0],a[1],a[2],a[3],a[4],a[5],a[6],size,source);
        else glCompressedTexImage2D(a[0],a[1],a[2],a[3],a[4],a[5],size,source);
        stats.uploaded_bytes+=data.size();
        break;
    }
    case Op::glTexImage2D:case Op::glTexSubImage2D:case Op::glReadPixels:
    case Op::glTexImage3D:case Op::glTexSubImage3D: {
        const bool volume=op==Op::glTexImage3D || op==Op::glTexSubImage3D;
        const bool read=op==Op::glReadPixels,sub=op==Op::glTexSubImage2D || op==Op::glTexSubImage3D;
        const unsigned pos=read?2:sub?(volume?5:4):3;
        const unsigned arg=read?4:volume?(sub?8:7):6;
        const auto w=a[pos],h=a[pos+1],d=volume?a[pos+2]:1u;
        const auto format=a[arg],type=a[arg+1],p=a[arg+2];
        if (w>32768 || h>32768 || d>32768) return fail(ctx,GL_INVALID_VALUE);
        const auto bpp=pixelBytes(format,type);
        if (!bpp) return fail(ctx,GL_INVALID_ENUM);
        const auto& pbo=read?ctx.pack_buffer:ctx.unpack_buffer;
        // Null pixels can specify storage alone for a full image. Nothing
        // crosses the bridge for this case, even when storage exceeds 64 MiB.
        const bool storage=!read && !sub && !pbo && !p;
        const auto layout=(read?ctx.pack:ctx.unpack).layout(storage?0:w,h,d,bpp,volume);
        if (!layout) return fail(ctx,GL_OUT_OF_MEMORY);
        const auto size=layout->span;
        if (pbo && !validOffset(pbo,p,size)) return fail(ctx,GL_INVALID_OPERATION);
        if (read && pbo) {
            glReadPixels(a[0],a[1],w,h,format,type,reinterpret_cast<void*>(std::uintptr_t{p}));
            pbo->invalidate();
        } else if (read) {
            if (size && !p) return fail(ctx,GL_INVALID_VALUE);
            // Validate all rows before committing any bytes back to ARM32.
            pixelRanges(*layout,h,1,[&](auto off,auto n){a.writable(Arguments::add(p,off),n);});
            std::vector<GLubyte> data(size);
            if (!ctx.checked([&]{glReadPixels(a[0],a[1],w,h,format,type,data.data());})) break;
            pixelRanges(*layout,h,1,[&](auto off,auto n){
                a.write(Arguments::add(p,off),data.data()+off,n);
                stats.readback_bytes+=n;
            });
        } else {
            if (!pbo && sub && size && !p) return fail(ctx,GL_INVALID_VALUE);
            std::vector<GLubyte> data;
            if (size && !pbo) {
                data.resize(size);
                pixelRanges(*layout,h,d,[&](auto off,auto n){
                    a.read(Arguments::add(p,off),data.data()+off,n);
                    stats.uploaded_bytes+=n;
                });
            }
            const auto* source=pbo?reinterpret_cast<const void*>(std::uintptr_t{p}):data.data();
            if (volume && sub) glTexSubImage3D(a[0],a[1],a[2],a[3],a[4],w,h,d,format,type,source);
            else if (volume) glTexImage3D(a[0],a[1],a[2],w,h,d,a[6],format,type,source);
            else if (sub) glTexSubImage2D(a[0],a[1],a[2],a[3],w,h,format,type,source);
            else glTexImage2D(a[0],a[1],a[2],w,h,a[5],format,type,source);
        }
        break;
    }
    default:return glArrays(op,ctx,a);
    }
    return 0;
}
}
