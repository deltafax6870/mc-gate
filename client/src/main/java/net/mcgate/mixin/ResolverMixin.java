package net.mcgate.mixin;
import net.mcgate.client.*;

import java.util.Optional;
import net.minecraft.client.multiplayer.resolver.*;
import org.spongepowered.asm.mixin.Mixin;
import org.spongepowered.asm.mixin.injection.*;
import org.spongepowered.asm.mixin.injection.callback.CallbackInfoReturnable;

@Mixin(value=ServerNameResolver.class,remap=false)
public abstract class ResolverMixin {
    @Inject(method="resolveAddress",at=@At("HEAD"),cancellable=true,remap=false)
    private void mcgate$resolve(ServerAddress address,CallbackInfoReturnable<Optional<ResolvedServerAddress>> cir){
        if(!ClientBridge.matches(address.getHost(),address.getPort()))return;
        try{cir.setReturnValue(ClientBridge.resolve(address.getHost(),address.getPort()).map(ResolvedServerAddress::from));}
        catch(Exception e){System.getLogger("mcgate").log(System.Logger.Level.WARNING,"protected-server authorization failed: "+e.getMessage());cir.setReturnValue(Optional.empty());}
    }
}
