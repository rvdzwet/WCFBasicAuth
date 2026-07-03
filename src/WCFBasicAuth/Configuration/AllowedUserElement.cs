using System.Configuration;

namespace WCFBasicAuth.Configuration
{
    /// <summary>
    /// Represents an individual `<add value="..." />` XML configuration element within an `<allowedUsers>` collection.
    /// </summary>
    public class AllowedUserElement : ConfigurationElement
    {
        [ConfigurationProperty("value", IsRequired = true, IsKey = true)]
        public string Value
        {
            get => (string)this["value"];
            set => this["value"] = value;
        }
    }

    /// <summary>
    /// Represents a configuration collection of <see cref="AllowedUserElement"/> elements.
    /// </summary>
    [ConfigurationCollection(typeof(AllowedUserElement), AddItemName = "add")]
    public class AllowedUserElementCollection : ConfigurationElementCollection
    {
        protected override ConfigurationElement CreateNewElement()
        {
            return new AllowedUserElement();
        }

        protected override object GetElementKey(ConfigurationElement element)
        {
            return ((AllowedUserElement)element).Value;
        }

        public void Add(AllowedUserElement element)
        {
            BaseAdd(element);
        }
    }
}
