package net.mcgate.mixin;
import net.mcgate.client.*;

import java.net.InetSocketAddress;
import io.netty.channel.*;
import io.netty.handler.ssl.SslHandler;
import net.minecraft.network.Connection;
import net.minecraft.server.network.EventLoopGroupHolder;
import org.spongepowered.asm.mixin.*;
import org.spongepowered.asm.mixin.injection.*;
import org.spongepowered.asm.mixin.injection.callback.*;

@Mixin(value=Connection.class,remap=false)
public abstract class ConnectionMixin implements ProtectedConnection {
    @Unique private ClientBridge.GateAddress mcgate$address;
    public void mcgate$protect(ClientBridge.GateAddress address){mcgate$address=address;}
    @Inject(method="connect",at=@At("HEAD"),remap=false)
    private static void mcgate$mark(InetSocketAddress address,EventLoopGroupHolder loops,Connection connection,CallbackInfoReturnable<ChannelFuture> cir){
        if(address instanceof ClientBridge.GateAddress gate)((ProtectedConnection)connection).mcgate$protect(gate);
    }
    @Inject(method="connect",at=@At("RETURN"),remap=false)
    private static void mcgate$failed(InetSocketAddress address,EventLoopGroupHolder loops,Connection connection,CallbackInfoReturnable<ChannelFuture> cir){
        if(address instanceof ClientBridge.GateAddress gate)cir.getReturnValue().addListener(future->{if(!future.isSuccess())gate.session.invalidate();});
    }
    @Inject(method="configurePacketHandler",at=@At("TAIL"),remap=false)
    private void mcgate$pipeline(ChannelPipeline pipeline,CallbackInfo ci){
        if(mcgate$address!=null){pipeline.addFirst("mcgate-proof",new GateHandler(mcgate$address.session,mcgate$address.contract));pipeline.addFirst("mcgate-tls",new SslHandler(mcgate$address.session.sslEngine()));}
    }
}
