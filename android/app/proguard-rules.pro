# Keep kotlinx.serialization serializers & @Serializable models
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.SerializationKt

-keep,includedescriptorclasses class com.lanxfer.network.**$$serializer { *; }
-keepclassmembers class com.lanxfer.network.** {
    *** Companion;
}
-keepclasseswithmembers class com.lanxfer.network.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# Keep Android entry points
-keep class com.lanxfer.ui.MainActivity { *; }
-keep class com.lanxfer.service.TransferForegroundService { *; }
