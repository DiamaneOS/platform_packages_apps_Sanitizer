/* Copyright (C) 2026 DiamaneOS */
package de.diamaneos.sanitizer;
import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.Arrays;

/** Checked scalar colour metadata follows exact reply and reservation lifetimes. */
public final class CustomColourReplyChecks {
    private static int passed, failed;
    private static final class Wire implements GuestLink.Channel {
        final byte[] bytes;
        int at;
        Wire(byte[] bytes) { this.bytes=bytes; }
        public int read(byte[] target,int offset,int length,long deadline) {
            int count=Math.min(length,bytes.length-at);
            if(count<=0) return 0;
            System.arraycopy(bytes,at,target,offset,count);
            at+=count;
            return count;
        }
        public void write(byte[] bytes,int offset,int length,long deadline) { }
        public void close() { }
    }
    private static final class Budget implements GuestLink.Budget {
        long held;
        int calls, refuseAt;
        public boolean reserve(String lane,long bytes) {
            if(++calls==refuseAt) return false;
            held+=bytes;
            return true;
        }
        public void release(String lane,long bytes) { held-=bytes; }
    }
    private static void check(boolean good,String name) {
        if(good) passed++;
        else { failed++; System.out.println("FAIL "+name); }
    }
    private static float[] description() {
        return new float[] {0.67224f,0.31111f,0.01947f,0.20528f,0.62567f,0.06087f,
                0.14919f,0.06322f,0.74457f,1,0,0,0,0,0,2.2f};
    }
    private static byte[] reply(int operation,int storage,float[] description,int end) {
        boolean probe=operation==2, frames=operation==6;
        int pixelBytes=probe ? 0 : (storage&1)!=0 ? 8 : 4;
        int bytes=(description==null ? 0 : description.length*4)+(frames?8:0)+pixelBytes;
        ByteBuffer out=ByteBuffer.allocate(40+bytes).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(GuestLink.FORMAT_PNG)
                .putInt(1).putInt(1).putInt(frames?1:0).putInt(bytes).putInt(8 | storage<<8);
        if(description!=null) for(float value:description) out.putFloat(value);
        if(frames) out.putInt(2).putInt(100);
        if(!probe) {
            if((storage&1)!=0) out.putShort((short)0x3000).putShort((short)0x3000).putShort((short)0x3000).putShort((short)0x3c00);
            else out.put(new byte[] {1,2,3,(byte)255});
        }
        if(frames) out.putInt(8,GuestLink.FORMAT_WEBP);
        return out.putInt(GuestLink.END_MAGIC).putInt(end).array();
    }
    private static GuestLink.Answer call(GuestLink link,int operation,int storage) throws Exception {
        Method method=GuestLink.class.getDeclaredMethod("call",int.class,int.class,int.class,int.class,int.class,
                int.class,GuestLink.Source.class,long.class);
        method.setAccessible(true);
        try {
            return (GuestLink.Answer)method.invoke(link,operation,operation==7?0:1,operation==7?0:1,
                    operation==7?1:storage,operation==7?1:0,operation==7?1 | storage<<16:0,
                    GuestLink.source(new byte[0],0),Long.MAX_VALUE);
        } catch(InvocationTargetException error) {
            Throwable cause=error.getCause();
            if(cause instanceof Exception) throw (Exception)cause;
            throw error;
        }
    }
    private static void accepts(int operation,int storage) {
        Budget budget=new Budget();
        GuestLink link=new GuestLink(new Wire(reply(operation,storage,description(),0)),false);
        link.setBudget(budget,"colour");
        try {
            GuestLink.Answer answer=call(link,operation,storage);
            java.lang.reflect.Field field=GuestLink.Answer.class.getDeclaredField("colorDescription");
            field.setAccessible(true);
            check(answer.status==0 && answer.colorSpace==8 && Arrays.equals(description(),(float[])field.get(answer))
                    && answer.reserved==budget.held && budget.held>=128,"custom positive "+operation+"/"+storage);
            budget.release("colour",answer.reserved);
        } catch(Exception error) { check(false,"custom positive "+operation+"/"+storage+" "+error); }
        finally { link.close(); }
        check(budget.held==0,"positive cleanup");
    }
    private static void refuses(String name,byte[] bytes) {
        Budget budget=new Budget();
        GuestLink link=new GuestLink(new Wire(bytes),false);
        link.setBudget(budget,"colour");
        try {
            GuestLink.Answer answer=call(link,7,0);
            budget.release("colour",answer.reserved);
            check(false,name);
        } catch(IOException expected) { check(true,name); }
        catch(Exception error) { check(false,name+" wrong exception "+error); }
        finally { link.close(); }
        check(budget.held==0,name+" rollback");
    }
    private static void noRoom(int operation,int refuseAt) {
        byte[] first=reply(operation,0,description(),0);
        byte[] ping=ByteBuffer.allocate(40).order(ByteOrder.LITTLE_ENDIAN).putInt(GuestLink.REPLY_MAGIC)
                .putInt(0).putInt(0).putInt(0).putInt(0).putInt(2).putInt(0).putInt(0)
                .putInt(GuestLink.END_MAGIC).putInt(0).array();
        byte[] joined=Arrays.copyOf(first,first.length+ping.length);
        System.arraycopy(ping,0,joined,first.length,ping.length);
        Wire wire=new Wire(joined);
        Budget budget=new Budget();budget.refuseAt=refuseAt;
        GuestLink link=new GuestLink(wire,false);link.setBudget(budget,"colour");
        try {
            GuestLink.Answer later=call(link,operation,0);
            check(later.noBudget && later.pixels==null && budget.held==0,"no room "+operation+"/"+refuseAt);
            GuestLink.Answer next=call(link,1,0);
            check(next.status==0 && next.extra==2 && wire.at==wire.bytes.length,"next reply stays aligned");
        } catch(Exception error) { check(false,"no room "+operation+"/"+refuseAt+" "+error); }
        finally { link.close(); }
        check(budget.held==0,"no room cleanup");
    }
    // 2e-3 L2: a straight thumbnail (WebP) is never turned or mirrored: such a reply breaks the protocol here.
    private static void straightThumbnail(int turn,boolean mirror) {
        ByteBuffer out=ByteBuffer.allocate(44).order(ByteOrder.LITTLE_ENDIAN);
        out.putInt(GuestLink.REPLY_MAGIC).putInt(0).putInt(GuestLink.FORMAT_WEBP).putInt(1).putInt(1)
                .putInt(turn | (mirror ? GuestLink.MIRRORED : 0)).putInt(4).putInt(2 << 8);
        out.put(new byte[] {1,2,3,(byte)255}).putInt(GuestLink.END_MAGIC).putInt(0);
        String name="straight thumbnail turn "+turn+" mirror "+mirror;
        GuestLink link=new GuestLink(new Wire(out.array()),false);
        try {
            GuestLink.Answer answer=call(link,3,2);
            check(turn==0 && !mirror && answer.status==0,name+" accepted");
        } catch(IOException expected) { check(turn!=0 || mirror,name+" refused"); }
        catch(Exception error) { check(false,name+" "+error); }
        finally { link.close(); }
    }
    static void run() throws Exception {
        straightThumbnail(0,false);straightThumbnail(90,false);straightThumbnail(0,true);straightThumbnail(180,true);
        accepts(2,0);accepts(3,0);accepts(6,0);
        for(int storage=0;storage<4;storage++) accepts(7,storage);
        for(int i=0;i<16;i++) for(float invalid:new float[] {Float.NaN,Float.POSITIVE_INFINITY,Float.NEGATIVE_INFINITY,65537.0f,-65537.0f}) {
            float[] values=description();values[i]=invalid;
            refuses("invalid scalar "+i+"/"+invalid,reply(7,0,values,0));
        }
        float[] singular=description();singular[0]=singular[3];singular[1]=singular[4];singular[2]=singular[5];
        refuses("singular matrix",reply(7,0,singular,0));
        for(float[] values:new float[][] {new float[16],Arrays.copyOf(description(),15),Arrays.copyOf(description(),17)})
            refuses("wrong descriptor shape",reply(7,0,values,0));
        for(int index:new int[] {9,10,11,12,15}) {
            float[] values=description();values[index]=-1;
            refuses("invalid transfer "+index,reply(7,0,values,0));
        }
        // A matrix ColorSpace.Rgb cannot build (it divides by zero) breaks the protocol, and every real one is kept. The
        // same matrices are in vm/color_description_test.cpp.
        float[][] unusable={{1,1,0,2,2,1,0,1,1},{1,0,0,0,1,0,0.1f,0,1},{0.5f,0.5f,0,0.5f,0.5f,0,-1,-1,0.1f},
                {0.1f,0.2f,0.3f,0.1f,0.2f,0.3f,0.1f,0.2f,0.31f},{1e-30f,2e-30f,3e-30f,0.4f,0.5f,0.6f,0.7f,0.8f,0.9f}};
        float[][] usable={{0.4360747f,0.2225045f,0.0139322f,0.3850649f,0.7168786f,0.0971045f,0.1430804f,0.0606169f,0.7141733f},
                {0.7977f,0.2880f,0,0.1352f,0.7119f,0,0.0313f,0.0001f,0.8249f},
                {0.6734f,0.2790f,-0.0019f,0.1656f,0.6753f,0.0300f,0.1251f,0.0456f,0.7969f},
                {0.67224f,0.31111f,0.01947f,0.20528f,0.62567f,0.06087f,0.14919f,0.06322f,0.74457f}};
        for(int i=0;i<unusable.length;i++) {
            float[] values=description();System.arraycopy(unusable[i],0,values,0,9);
            check(!de.diamaneos.sanitizer.decode.DecodeChecks.isColorDescription(values),"unusable matrix "+i+" is no description");
            refuses("unusable matrix "+i,reply(7,0,values,0));
        }
        for(int i=0;i<usable.length;i++) {
            float[] values=description();System.arraycopy(usable[i],0,values,0,9);
            check(de.diamaneos.sanitizer.decode.DecodeChecks.isColorDescription(values),"usable matrix "+i+" is a description");
            Budget budget=new Budget();
            GuestLink link=new GuestLink(new Wire(reply(7,0,values,0)),false);link.setBudget(budget,"colour");
            try { GuestLink.Answer answer=call(link,7,0);check(answer.status==0 && answer.colorSpace==8,"usable matrix "+i+" kept");
                budget.release("colour",answer.reserved); }
            catch(Exception error) { check(false,"usable matrix "+i+" "+error); } finally { link.close(); }
        }
        noRoom(2,1);noRoom(3,1);noRoom(3,2);noRoom(6,1);noRoom(6,2);noRoom(7,1);noRoom(7,2);
        Budget budget=new Budget();GuestLink link=new GuestLink(new Wire(reply(7,0,description(),3)),false);
        link.setBudget(budget,"colour");
        try { GuestLink.Answer late=call(link,7,0);check(late.status==3 && late.pixels==null && budget.held==0,"late terminal rollback"); }
        catch(Exception error) { check(false,"late terminal "+error); } finally { link.close(); }
        byte[] complete=reply(7,0,description(),0);
        for(int length=0;length<complete.length;length++) refuses("truncated custom reply "+length,Arrays.copyOf(complete,length));
        System.out.println("CUSTOM-COLOUR-REPLY pass="+passed+" fail="+failed);
        if(failed!=0) throw new AssertionError("custom colour reply checks failed");
    }
    public static void main(String[] arguments) throws Exception { run(); }
}
