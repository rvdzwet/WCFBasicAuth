using System.Configuration;

namespace WCFBasicAuth.Configuration
{
    /// <summary>
    /// Represents an individual `<add value="..." />` XML configuration element within an `<allowedRoles>` collection.
    /// </summary>
    public class AllowedRoleElement : ConfigurationElement
    {
        [ConfigurationProperty("value", IsRequired = true, IsKey = true)]
        public string Value
        {
            get => (string)this["value"];
            set => this["value"] = value;
        }
    }

    /// <summary>
    /// Represents a configuration collection of <see cref="AllowedRoleElement"/> elements.
    /// </summary>
    [ConfigurationCollection(typeof(AllowedRoleElement), AddItemName = "add")]
    public class AllowedRoleElementCollection : ConfigurationElementCollection
    {
        protected override ConfigurationElement CreateNewElement()
        {
            return new AllowedRoleElement();
        }

        protected override object GetElementKey(ConfigurationElement element)
        {
            return ((AllowedRoleElement)element).Value;
        }

        public void Add(AllowedRoleElement element)
        {
            BaseAdd(element);
        }
    }
}
