# Calabiyau Language Patch (By QuangMC)
</br>
Extracted, ready-to-use Patch for applying (Any) Language into CalabiYau or Strinova!!!  
</br>

## How da fuck CalabiYau use Strinova language file ???
~~In the game code, it load the localization from "Localization" folder (duh). But it doesn't exist in CalabiYau, so the simple way is extract localization from Strinova and paste into that so the game will load it before it download the Chinese localization.~~

Well, You see... CalabiYau and Strinova are made by IDS, basically everything else is the same except for some data ( include the Language Option In-game ). That mean you can bring your familiar language into the other version by any means! (Yay!!!)</br><br>
Before the game runs ( aka show on the screen), it checks for the ``Localization`` folder for ``.locres`` reference file. CalabiYau don't have that so they rely on built-in Chinese text that we could override by adding the folder back.
>VI: Hai game cùng code, chỉ khác mỗi dữ liệu nên vẫn thêm/đổi ngôn ngữ vào game được. Game kiểm tra Folder ``Localization`` có chứa file ``Game.locres`` (UE it is.) nên nếu không có sẽ auto Tiếng Trung.
><br><br>
>Bên Trung Quốc không có Folder này nhưng vẫn dùng đc nếu thêm vào.

<br>

## Ok, how do i apply this ?
  > Global version, or any modified version (Gzone)

Download the ``Language.zip`` file, copy the ``Localization`` folder to Game\PM\Content and you pretty much done.
<br><br>
Giải nén ``Language.zip``, copy folder ``Localization`` vào mục ``Game\PM\Content`` là xong.
  > CalabiYau 

Download and extract the ``Language.zip`` file, copy ``Localization`` to ``CalabiyauGame\PM\Content``.<br> Open the folder contain your language, copy the ``.locres`` file into ``zh-Hans`` and ``zh-Hant-TW`` folder and you are done.
(ex: Copy ``.locres`` from ``en`` folder into ``zh-Hans`` and ``zh-Hant-TW`` folder.)
<br><br>
Giải nén ``Language.zip``, copy folder ``Localization`` vào mục ``Game\PM\Content``. Nếu dùng Tiếng việt thì mở folder ``vi``, copy file ``.locres`` ( hoặc tải ``Thanh_Bulun.locres`` ) rồi chuyển vào hai folder ``zh-Hans`` và ``zh-Hant-TW`` là xong.
### **File để tên là ``Game.locres`` nhé!!**
