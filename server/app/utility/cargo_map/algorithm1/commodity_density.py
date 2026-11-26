# import dependency
from decimal import Decimal



# define goods density
COMMODITY_DENSITY = {
    # general cargo
    "GEN": Decimal("167"),

    # electronics
    "ELECTRONICS": Decimal("150"),

    # clothing and textiles
    "TEXTILES": Decimal("120"),

    # furniture
    "FURNITURE": Decimal("100"),

    # machinery and industrial equipment
    "MACHINERY": Decimal("300"),

    # automobile parts
    "AUTO_PARTS": Decimal("250"),

    # food and agricultural products
    "FOOD": Decimal("250"),

    # fresh produce
    "PRODUCE": Decimal("200"),

    # pharmaceuticals
    "PHARMACEUTICALS": Decimal("200"),

    # paper and printed materials
    "PAPER": Decimal("400"),

    # plastic products
    "PLASTICS": Decimal("150"),

    # personal effects
    "PERSONAL_EFFECTS": Decimal("120"),

    # building materials
    "BUILDING_MATERIALS": Decimal("500")
}
